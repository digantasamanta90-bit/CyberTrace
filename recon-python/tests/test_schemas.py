"""Unit tests for the shared CyberTrace Graph JSON Pydantic contract."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas import ExposureFinding, ReconRequest, ScanResult, ScanSummary

FIXTURE_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "sample_contract.json"


def test_sample_contract_fixture_is_valid_and_referentially_intact() -> None:
    """sample_contract.json must satisfy ScanResult and have no orphan references."""
    raw = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    result = ScanResult.model_validate(raw)

    node_ids = [node.id for node in result.nodes]
    assert len(node_ids) == len(set(node_ids)), "Node IDs must be unique."
    node_id_set = set(node_ids)

    node_types = {node.type for node in result.nodes}
    assert {"domain", "subdomain", "ip", "hosting"}.issubset(node_types)
    assert len([n for n in result.nodes if n.type == "subdomain"]) >= 2
    assert len(result.findings) >= 1

    for edge in result.edges:
        assert edge.source in node_id_set, f"Orphan edge source: {edge.source}"
        assert edge.target in node_id_set, f"Orphan edge target: {edge.target}"

    for finding in result.findings:
        assert finding.node_id in node_id_set, f"Orphan finding node_id: {finding.node_id}"


def test_invalid_exposure_scores_fail_validation() -> None:
    """Exposure scores and finding points outside 0..100 must be rejected."""
    with pytest.raises(ValidationError):
        ScanSummary(
            total_nodes=1,
            total_edges=0,
            subdomains_found=0,
            unique_ips=0,
            unique_asns=0,
            technologies_detected=0,
            exposure_score=101,
            risk_level="Critical",
        )

    with pytest.raises(ValidationError):
        ExposureFinding(
            id="f1",
            rule_id="TEST",
            severity="high",
            points=105,
            node_id="domain:example.com",
            title="Invalid points",
            description="Exceeds maximum score.",
            remediation="Cap at 100.",
        )


def test_recon_request_requires_authorization_and_valid_domain() -> None:
    """ReconRequest must enforce authorized=True and valid public FQDNs."""
    req = ReconRequest(domain="HTTPS://Example.COM/about", authorized=True)
    assert req.domain == "example.com"
    assert req.authorized is True

    with pytest.raises(ValidationError):
        ReconRequest(domain="example.com", authorized=False)

    with pytest.raises(ValidationError):
        ReconRequest(domain="127.0.0.1", authorized=True)

    with pytest.raises(ValidationError):
        ReconRequest(domain="localhost", authorized=True)
