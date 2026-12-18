"""Automated integrity validation across every JSON fixture in fixtures/."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.schemas import ScanResult

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"
FIXTURE_FILES = sorted(FIXTURES_DIR.glob("*.json"))


@pytest.mark.parametrize("fixture_path", FIXTURE_FILES, ids=lambda p: p.name)
def test_fixture_matches_contract_and_graph_invariants(fixture_path: Path) -> None:
    """Every fixture JSON must satisfy ScanResult, summary counts, and graph integrity."""
    raw = json.loads(fixture_path.read_text(encoding="utf-8"))
    result = ScanResult.model_validate(raw)

    # Unique node IDs
    node_ids = [node.id for node in result.nodes]
    assert len(node_ids) == len(set(node_ids)), f"Duplicate node IDs in {fixture_path.name}"
    node_map = {node.id: node for node in result.nodes}

    # Unique edge IDs, zero orphan edges, no self-loops
    edge_ids = [edge.id for edge in result.edges]
    assert len(edge_ids) == len(set(edge_ids)), f"Duplicate edge IDs in {fixture_path.name}"

    for edge in result.edges:
        assert edge.source in node_map, f"Orphan source {edge.source} in {fixture_path.name}"
        assert edge.target in node_map, f"Orphan target {edge.target} in {fixture_path.name}"
        assert edge.source != edge.target, f"Self-loop edge {edge.id} in {fixture_path.name}"

    # Every finding references a valid node and reflects escalated node risk
    risk_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for finding in result.findings:
        assert finding.node_id in node_map, (
            f"Orphan finding node_id {finding.node_id} in {fixture_path.name}"
        )
        node = node_map[finding.node_id]
        assert risk_order[node.risk] >= risk_order[finding.severity], (
            f"Node {node.id} risk {node.risk} not escalated for {finding.rule_id}"
        )
        flags = node.metadata.get("flags", [])
        assert len(flags) >= 1, (
            f"Node {node.id} has empty metadata.flags for {finding.rule_id}"
        )
        if fixture_path.name != "sample_contract.json":
            assert finding.rule_id in flags, (
                f"Node {node.id} missing {finding.rule_id} in metadata.flags"
            )

    # Exact summary counts
    assert result.summary.total_nodes == len(result.nodes)
    assert result.summary.total_edges == len(result.edges)
    assert result.summary.subdomains_found == sum(
        1 for n in result.nodes if n.type == "subdomain"
    )
    assert result.summary.unique_ips == sum(1 for n in result.nodes if n.type == "ip")
    assert result.summary.unique_asns == sum(
        1 for n in result.nodes if n.type == "hosting"
    )
    assert result.summary.technologies_detected == sum(
        1 for n in result.nodes if n.type == "technology"
    )


def test_showcase_fixtures_exist_and_span_all_risk_tiers() -> None:
    """The 3 showcase fixtures must exist and span High, Moderate, and Low risk."""
    expected = {
        "leaky_staging_org.json": "High",
        "university_portal.json": "Moderate",
        "saas_cloud_app.json": "Low",
    }

    for filename, expected_tier in expected.items():
        path = FIXTURES_DIR / filename
        assert path.exists(), f"Missing showcase fixture: {filename}"
        parsed = ScanResult.model_validate(json.loads(path.read_text(encoding="utf-8")))
        assert parsed.summary.risk_level == expected_tier
        assert parsed.mode == "fixture"
        present_types = {n.type for n in parsed.nodes}
        assert {
            "domain",
            "subdomain",
            "ip",
            "hosting",
            "ssl_cert",
            "technology",
            "registrar",
        }.issubset(present_types)
