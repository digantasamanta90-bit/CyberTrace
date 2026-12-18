"""Pydantic v2 models enforcing CyberTrace's shared Graph JSON contract."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.security import normalize_and_validate_domain

NodeType = Literal[
    "domain",
    "subdomain",
    "ip",
    "hosting",
    "ssl_cert",
    "technology",
    "registrar",
]

EdgeRelation = Literal[
    "HAS_SUBDOMAIN",
    "REGISTERED_WITH",
    "HAS_RECORD",
    "RESOLVES_TO",
    "CNAME_TO",
    "HOSTED_BY",
    "SECURED_BY",
    "USES_TECH",
]

RiskLevel = Literal["info", "low", "medium", "high", "critical"]


class GraphNode(BaseModel):
    """Single entity node in the CyberTrace relationship graph."""

    id: str = Field(min_length=1)
    type: NodeType
    label: str = Field(min_length=1)
    risk: RiskLevel
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Directed relationship edge connecting two graph nodes."""

    id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    target: str = Field(min_length=1)
    relation: EdgeRelation


class ExposureFinding(BaseModel):
    """Explainable security finding tied to a specific graph node."""

    id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    severity: RiskLevel
    points: int = Field(ge=0, le=100)
    node_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    remediation: str = Field(min_length=1)


class ScanSummary(BaseModel):
    """Aggregated metrics and deterministic Exposure Score for a scan."""

    total_nodes: int = Field(ge=0)
    total_edges: int = Field(ge=0)
    subdomains_found: int = Field(ge=0)
    unique_ips: int = Field(ge=0)
    unique_asns: int = Field(ge=0)
    technologies_detected: int = Field(ge=0)
    exposure_score: int = Field(ge=0, le=100)
    risk_level: str = Field(min_length=1)


class ScanResult(BaseModel):
    """Top-level payload returned by the recon engine and consumed by D3.js."""

    scan_id: str = Field(min_length=1)
    target_domain: str = Field(min_length=1)
    scanned_at: datetime
    mode: Literal["live", "fixture"]
    summary: ScanSummary
    warnings: list[str] = Field(default_factory=list)
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    findings: list[ExposureFinding] = Field(default_factory=list)


class ReconRequest(BaseModel):
    """Validated internal request to initiate a passive domain recon scan."""

    domain: str
    authorized: bool

    @field_validator("authorized")
    @classmethod
    def require_authorization(cls, value: bool) -> bool:
        """Reject any scan request lacking explicit user authorization."""
        if value is not True:
            raise ValueError("Explicit domain inspection authorization is required.")
        return value

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        """Normalize and validate the target domain as a public FQDN."""
        return normalize_and_validate_domain(value)
