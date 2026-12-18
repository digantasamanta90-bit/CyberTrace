import InspectorDrawer from "./InspectorDrawer.jsx";

function getTierClass(riskLevel) {
  const normalized = String(riskLevel || "Low").toLowerCase();
  if (normalized === "high") return "tier-high";
  if (normalized === "elevated") return "tier-elevated";
  if (normalized === "moderate") return "tier-moderate";
  return "tier-low";
}

export default function ExposureSidebar({
  scanResult,
  selectedNodeId,
  activeTab = "exposure",
  onChangeTab,
  onFocusNode,
  onJumpToNode,
  onSelectFinding,
}) {
  if (!scanResult) {
    return (
      <aside className="sidebar-pane" aria-label="Exposure score and findings">
        <div className="sidebar-section">
          <div className="section-heading">Exposure Score</div>
          <p style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
            Run a passive scan or load a demo snapshot to inspect exposure score
            breakdown, findings, and entity metadata.
          </p>
        </div>
      </aside>
    );
  }

  const summary = scanResult.summary ?? {};
  const findings = scanResult.findings ?? [];
  const selectedNode =
    (scanResult.nodes ?? []).find((n) => n.id === selectedNodeId) ?? null;

  return (
    <aside className="sidebar-pane" aria-label="Exposure and Node Inspector">
      <div className="sidebar-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "exposure"}
          className={`sidebar-tab ${activeTab === "exposure" ? "active" : ""}`}
          onClick={() => onChangeTab?.("exposure")}
        >
          Exposure ({findings.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "inspector"}
          className={`sidebar-tab ${activeTab === "inspector" ? "active" : ""}`}
          onClick={() => onChangeTab?.("inspector")}
        >
          Inspector
          {selectedNode && <span className="tab-dot" aria-hidden="true" />}
        </button>
      </div>

      {activeTab === "exposure" ? (
        <>
          <div className="sidebar-section">
            <div className="section-heading">Exposure Score</div>
            <div className="score-card">
              <div className={`score-gauge ${getTierClass(summary.risk_level)}`}>
                <span className="score-value mono">{summary.exposure_score ?? 0}</span>
                <span className="score-max">/ 100</span>
              </div>
              <div>
                <div style={{ fontSize: "1rem", fontWeight: 700 }}>
                  {summary.risk_level || "Low"} Exposure
                </div>
                <div
                  style={{
                    fontSize: "0.78rem",
                    color: "var(--text-muted)",
                    marginTop: "0.2rem",
                  }}
                >
                  {findings.length} finding{findings.length === 1 ? "" : "s"} across{" "}
                  {summary.total_nodes ?? 0} nodes
                </div>
              </div>
            </div>
          </div>

          <div className="findings-scroll">
            <div className="section-heading" style={{ marginBottom: 0 }}>
              Explainable Findings ({findings.length})
            </div>

            {findings.length === 0 ? (
              <div
                style={{
                  padding: "0.85rem",
                  borderRadius: "8px",
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-input)",
                  fontSize: "0.8rem",
                  color: "var(--text-muted)",
                }}
              >
                No exposure rules triggered for this snapshot.
              </div>
            ) : (
              findings.map((finding) => {
                const isSelected = finding.node_id === selectedNodeId;
                return (
                  <button
                    key={finding.id}
                    type="button"
                    className={`finding-card ${isSelected ? "selected" : ""}`}
                    onClick={() => (onSelectFinding || onJumpToNode)?.(finding.node_id)}
                  >
                    <div className="finding-top">
                      <span className={`risk-badge risk-${finding.severity}`}>
                        {finding.severity}
                      </span>
                      <span className="finding-points">+{finding.points} pts</span>
                    </div>
                    <div className="finding-title">{finding.title}</div>
                    <div className="finding-desc">{finding.description}</div>
                    <span className="finding-node-id mono">{finding.node_id}</span>
                  </button>
                );
              })
            )}
          </div>
        </>
      ) : (
        <InspectorDrawer
          scanResult={scanResult}
          node={selectedNode}
          onFocusNode={onFocusNode}
          onJumpToNode={onJumpToNode}
        />
      )}
    </aside>
  );
}
