import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  X,
  XCircle,
} from "lucide-react";

const STAGES = [
  { key: "root_discovery", label: "Wave 1: DNS, RDAP & Subdomains" },
  { key: "infrastructure", label: "Wave 2: IP Resolution & Hosting ASN" },
  { key: "done", label: "Wave 3: TLS, Tech Stack & Risk Scoring" },
];

export default function ScanProgressTracker({
  isScanning,
  stage,
  percent,
  message,
  stageStats,
  isCached,
  warnings,
  warningsDismissed,
  onDismissWarnings,
  error,
  onDismissError,
}) {
  const [warningsExpanded, setWarningsExpanded] = useState(false);
  const [mobileDetailsOpen, setMobileDetailsOpen] = useState(false);

  const hasVisibleWarnings = !warningsDismissed && warnings && warnings.length > 0;
  const shouldRender = isScanning || Boolean(error) || hasVisibleWarnings || percent > 0;

  if (!shouldRender) {
    return null;
  }

  const stageRank = {
    idle: -1,
    root_discovery: 0,
    infrastructure: 1,
    cache: 2,
    done: 2,
  };
  const currentIdx = stageRank[stage] ?? -1;
  const isCompleted = !isScanning && percent === 100 && !error;

  const visibleWarnings =
    hasVisibleWarnings && !warningsExpanded && warnings.length > 2
      ? warnings.slice(0, 2)
      : warnings;

  return (
    <section
      className={`tracker-container ${isCompleted ? "tracker-completed" : ""} ${mobileDetailsOpen ? "mobile-details-open" : ""}`}
      aria-label="Scan progress and status"
    >
      {/* Mobile-only compact summary row when scan completes (hidden on desktop) */}
      {isCompleted && (
        <div className="tracker-compact-row">
          <div className="tracker-compact-left">
            <CheckCircle2 size={15} color="#10B981" style={{ flexShrink: 0 }} />
            <span>{message || "Scan complete"}</span>
            {isCached && <span className="mode-badge cached">Cached</span>}
          </div>

          <div className="tracker-compact-right">
            {hasVisibleWarnings && (
              <button
                type="button"
                className="compact-warn-pill"
                onClick={() => setMobileDetailsOpen((v) => !v)}
              >
                <AlertTriangle size={12} />
                <span>{warnings.length}</span>
              </button>
            )}
            <button
              type="button"
              className="compact-details-btn"
              onClick={() => setMobileDetailsOpen((v) => !v)}
              aria-expanded={mobileDetailsOpen}
            >
              <span>{mobileDetailsOpen ? "Hide" : "Details"}</span>
              {mobileDetailsOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            </button>
          </div>
        </div>
      )}

      {(isScanning || percent > 0) && (
        <div className="tracker-full-body">
          <div className="tracker-header">
            <div className="tracker-steps">
              {STAGES.map((item, idx) => {
                const isDone =
                  percent === 100 || (!isScanning && currentIdx > idx) || currentIdx > idx;
                const isActive = isScanning && currentIdx === idx;
                const chipClass = isDone ? "done" : isActive ? "active" : "";

                return (
                  <div key={item.key} className={`step-chip ${chipClass}`}>
                    {isDone ? (
                      <CheckCircle2 size={13} />
                    ) : isActive ? (
                      <Loader2 size={13} className="spin" />
                    ) : (
                      <span>{idx + 1}.</span>
                    )}
                    <span>{item.label}</span>
                  </div>
                );
              })}
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              {isCached && <span className="mode-badge cached">Cached Result</span>}
              <span className="mono" style={{ fontSize: "0.8rem", color: "var(--accent-domain)" }}>
                {percent}%
              </span>
            </div>
          </div>

          <div className="progress-bar-track">
            <div className="progress-bar-fill" style={{ width: `${percent}%` }} />
          </div>

          <div className="tracker-meta">
            <span>{message || (isScanning ? "Running passive recon..." : "Scan complete")}</span>
            {stageStats && Object.keys(stageStats).length > 0 && (
              <div className="stats-pills">
                {Object.entries(stageStats).map(([key, val]) => (
                  <span key={key} className="stat-pill mono">
                    {key}: {String(val)}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {error && (
        <div className="banner banner-error" role="alert">
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <XCircle size={16} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
          <button
            type="button"
            className="banner-close"
            onClick={onDismissError}
            aria-label="Dismiss error"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {hasVisibleWarnings && (
        <div className="banner banner-warn tracker-warnings-banner">
          <div style={{ display: "flex", alignItems: "flex-start", gap: "0.5rem", flex: 1 }}>
            <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: "1px" }} />
            <div>
              <strong>Partial Warnings ({warnings.length}):</strong>{" "}
              {visibleWarnings.join(" • ")}
              {warnings.length > 2 && (
                <button
                  type="button"
                  className="warning-expand-btn"
                  onClick={() => setWarningsExpanded((v) => !v)}
                >
                  {warningsExpanded ? "Show less" : `Show all ${warnings.length}`}
                </button>
              )}
            </div>
          </div>
          <button
            type="button"
            className="banner-close"
            onClick={onDismissWarnings}
            aria-label="Dismiss warnings"
          >
            <X size={14} />
          </button>
        </div>
      )}
    </section>
  );
}
