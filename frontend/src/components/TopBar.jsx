import { Radar, RefreshCw } from "lucide-react";

function formatFixtureTitle(name) {
  return String(name || "")
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export default function TopBar({
  health,
  onRefreshHealth,
  fixtures,
  selectedFixture,
  onSelectFixture,
  recentScans,
  selectedRecentId,
  onSelectRecentScan,
  isBusy,
}) {
  const isGatewayOk = health?.status === "ok";
  const isPythonReady = isGatewayOk && health?.recon_engine === "reachable";

  let statusClass = "error";
  let statusText = "Backend Offline";
  if (isPythonReady) {
    statusClass = "ok";
    statusText = "Engine Ready";
  } else if (isGatewayOk) {
    statusClass = "warn";
    statusText = "Gateway Only / Demo Mode";
  }

  return (
    <header className="top-bar">
      <div className="top-bar-brand-row">
        <div className="brand-group">
          <div className="brand-logo" aria-hidden="true">
            <Radar size={20} />
          </div>
          <div>
            <div className="brand-title">CyberTrace</div>
            <div className="brand-subtitle">Digital Footprint Explorer</div>
          </div>
        </div>

        <button
          type="button"
          className="health-pill health-pill-mobile"
          onClick={onRefreshHealth}
          title="Click to refresh gateway and recon engine health"
        >
          <span className={`status-dot ${statusClass}`} />
          <span>{isPythonReady ? "Engine Ready" : isGatewayOk ? "Demo Mode" : "Offline"}</span>
          <RefreshCw size={12} />
        </button>
      </div>

      <div className="top-controls">
        <div className="select-group">
          <label className="select-label" htmlFor="demo-fixture-select">
            Demo
          </label>
          <select
            id="demo-fixture-select"
            className="select-control"
            value={selectedFixture}
            onChange={(e) => {
              if (e.target.value) {
                onSelectFixture(e.target.value);
              }
            }}
            disabled={isBusy || fixtures.length === 0}
          >
            <option value="">
              {fixtures.length === 0 ? "No fixtures" : "Load demo snapshot..."}
            </option>
            {fixtures.map((fx) => (
              <option key={fx.name} value={fx.name}>
                {formatFixtureTitle(fx.name)} — {fx.risk_level} ({fx.exposure_score}/100)
              </option>
            ))}
          </select>
        </div>

        <div className="select-group">
          <label className="select-label" htmlFor="recent-scans-select">
            History
          </label>
          <select
            id="recent-scans-select"
            className="select-control"
            value={selectedRecentId}
            onChange={(e) => {
              if (e.target.value) {
                onSelectRecentScan(e.target.value);
              }
            }}
            disabled={isBusy || recentScans.length === 0}
          >
            <option value="">
              {recentScans.length === 0 ? "No cached scans" : "Recent scans..."}
            </option>
            {recentScans.map((scan) => (
              <option key={scan.scan_id} value={scan.scan_id}>
                {scan.target_domain} — {scan.exposure_score}/100 ({scan.risk_level})
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          className="health-pill health-pill-desktop"
          onClick={onRefreshHealth}
          title="Click to refresh gateway and recon engine health"
        >
          <span className={`status-dot ${statusClass}`} />
          <span>{statusText}</span>
          <RefreshCw size={12} />
        </button>
      </div>
    </header>
  );
}
