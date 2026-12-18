import { useCallback, useEffect, useRef, useState } from "react";

import {
  fetchFixtures,
  fetchHealth,
  fetchRecentScans,
  fetchScanById,
  loadFixture,
  startLiveScan,
  subscribeScanStream,
} from "./api/scanClient.js";
import AuthGateModal from "./components/AuthGateModal.jsx";
import ErrorBoundary from "./components/ErrorBoundary.jsx";
import ExposureSidebar from "./components/ExposureSidebar.jsx";
import FootprintGraph from "./components/FootprintGraph.jsx";
import GraphFilterBar from "./components/GraphFilterBar.jsx";
import GraphStagePlaceholder from "./components/GraphStagePlaceholder.jsx";
import ScanControlBar from "./components/ScanControlBar.jsx";
import ScanProgressTracker from "./components/ScanProgressTracker.jsx";
import TopBar from "./components/TopBar.jsx";
import { exportGraphPNG, exportScanJSON } from "./utils/exportUtils.js";
import { ALL_NODE_TYPES, computeVisibleNodeIds } from "./utils/graphStyle.js";

const IDLE_PROGRESS = {
  stage: "idle",
  percent: 0,
  message: "",
  stats: null,
};

export default function App() {
  const [health, setHealth] = useState({
    status: "checking",
    recon_engine: "unreachable",
    cache_ready: false,
  });
  const [fixtures, setFixtures] = useState([]);
  const [selectedFixture, setSelectedFixture] = useState("");
  const [recentScans, setRecentScans] = useState([]);
  const [selectedRecentId, setSelectedRecentId] = useState("");

  const [domainInput, setDomainInput] = useState("");
  const [forceRefresh, setForceRefresh] = useState(false);
  const [pendingAuthDomain, setPendingAuthDomain] = useState(null);

  const [isScanning, setIsScanning] = useState(false);
  const [isCached, setIsCached] = useState(false);
  const [progressState, setProgressState] = useState(IDLE_PROGRESS);
  const [scanResult, setScanResult] = useState(null);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [focusRequest, setFocusRequest] = useState(null);
  const [scanError, setScanError] = useState("");
  const [warningsDismissed, setWarningsDismissed] = useState(false);

  // Session 8 filter, sidebar tab, and export states
  const [visibleTypes, setVisibleTypes] = useState(() => new Set(ALL_NODE_TYPES));
  const [riskOnly, setRiskOnly] = useState(false);
  const [sidebarTab, setSidebarTab] = useState("exposure");
  const [mobilePane, setMobilePane] = useState("graph");
  const [isExportingPng, setIsExportingPng] = useState(false);
  const [exportNotice, setExportNotice] = useState("");

  const streamCleanupRef = useRef(null);
  const focusNonceRef = useRef(0);

  const closeActiveStream = useCallback(() => {
    if (streamCleanupRef.current) {
      streamCleanupRef.current();
      streamCleanupRef.current = null;
    }
  }, []);

  const resetViewPreferences = useCallback(() => {
    setVisibleTypes(new Set(ALL_NODE_TYPES));
    setRiskOnly(false);
    setSidebarTab("exposure");
    setMobilePane("graph");
    setSelectedNodeId(null);
    setFocusRequest(null);
    setExportNotice("");
  }, []);

  const handleResetWorkspace = useCallback(() => {
    closeActiveStream();
    setIsScanning(false);
    setIsCached(false);
    setScanResult(null);
    setSelectedFixture("");
    setSelectedRecentId("");
    setScanError("");
    setProgressState(IDLE_PROGRESS);
    resetViewPreferences();
  }, [closeActiveStream, resetViewPreferences]);

  const triggerFocusCamera = useCallback((nodeId, delayMs = 0) => {
    if (!nodeId) return;
    const fire = () => {
      focusNonceRef.current += 1;
      setFocusRequest({ nodeId, nonce: focusNonceRef.current });
    };
    if (delayMs > 0) {
      setTimeout(fire, delayMs);
    } else {
      fire();
    }
  }, []);

  // Click directly on graph node or background
  const handleSelectNodeFromGraph = useCallback((nodeId) => {
    setSelectedNodeId(nodeId);
    if (nodeId) {
      setSidebarTab("inspector");
    }
  }, []);

  // Jump from finding, search dropdown, or 1-hop neighbor chip
  const handleJumpToNode = useCallback(
    (nodeId) => {
      if (!nodeId || !scanResult) return;
      const targetNode = (scanResult.nodes ?? []).find((n) => n.id === nodeId);
      let filterChanged = false;
      let nextTypes = visibleTypes;
      let nextRiskOnly = riskOnly;

      if (targetNode && !visibleTypes.has(targetNode.type)) {
        nextTypes = new Set(visibleTypes);
        nextTypes.add(targetNode.type);
        setVisibleTypes(nextTypes);
        filterChanged = true;
      }

      if (nextRiskOnly) {
        const currentlyVisible = computeVisibleNodeIds(
          scanResult,
          nextTypes,
          true,
        );
        if (!currentlyVisible.has(nodeId)) {
          nextRiskOnly = false;
          setRiskOnly(false);
          filterChanged = true;
        }
      }

      setSelectedNodeId(nodeId);
      setSidebarTab("inspector");
      triggerFocusCamera(nodeId, filterChanged ? 65 : 0);
    },
    [scanResult, visibleTypes, riskOnly, triggerFocusCamera],
  );

  const handleFindingJump = useCallback(
    (nodeId) => {
      handleJumpToNode(nodeId);
      setMobilePane("graph");
    },
    [handleJumpToNode],
  );

  const handleFocusFromInspector = useCallback(
    (nodeId) => {
      setMobilePane("graph");
      triggerFocusCamera(nodeId, 50);
    },
    [triggerFocusCamera],
  );

  // Clear selectedNodeId if filters hide the selected node
  useEffect(() => {
    if (!scanResult || !selectedNodeId) return;
    const visibleIds = computeVisibleNodeIds(scanResult, visibleTypes, riskOnly);
    if (!visibleIds.has(selectedNodeId)) {
      setSelectedNodeId(null);
    }
  }, [scanResult, visibleTypes, riskOnly, selectedNodeId]);

  const handleToggleType = useCallback((type) => {
    if (type === "domain") return;
    setVisibleTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  }, []);

  const handleToggleRiskOnly = useCallback(() => {
    setRiskOnly((prev) => !prev);
  }, []);

  const handleResetFilters = useCallback(() => {
    setVisibleTypes(new Set(ALL_NODE_TYPES));
    setRiskOnly(false);
  }, []);

  const handleExportJSON = useCallback(() => {
    try {
      exportScanJSON(scanResult);
      setExportNotice("Exported JSON report.");
      setTimeout(() => setExportNotice(""), 2500);
    } catch (err) {
      setExportNotice(err instanceof Error ? err.message : "JSON export failed.");
    }
  }, [scanResult]);

  const handleExportPNG = useCallback(async () => {
    setIsExportingPng(true);
    setExportNotice("");
    try {
      await exportGraphPNG(scanResult, "cybertrace-graph-svg");
      setExportNotice("Exported PNG graph snapshot.");
      setTimeout(() => setExportNotice(""), 2500);
    } catch (err) {
      setExportNotice(err instanceof Error ? err.message : "PNG export failed.");
    } finally {
      setIsExportingPng(false);
    }
  }, [scanResult]);

  const refreshHealth = useCallback(async () => {
    const info = await fetchHealth();
    setHealth(info);
  }, []);

  const refreshRecentScans = useCallback(async () => {
    try {
      const list = await fetchRecentScans();
      setRecentScans(list);
    } catch {
      // Gateway may be offline during demo startup
    }
  }, []);

  useEffect(() => {
    let mounted = true;

    async function bootstrap() {
      const [healthInfo, fixtureList, recentList] = await Promise.all([
        fetchHealth(),
        fetchFixtures().catch(() => []),
        fetchRecentScans().catch(() => []),
      ]);
      if (!mounted) return;
      setHealth(healthInfo);
      setFixtures(fixtureList);
      setRecentScans(recentList);
    }

    bootstrap();

    return () => {
      mounted = false;
      closeActiveStream();
    };
  }, [closeActiveStream]);

  const handleSelectFixture = async (name) => {
    closeActiveStream();
    setIsScanning(false);
    setScanError("");
    setWarningsDismissed(false);
    setSelectedRecentId("");

    try {
      const result = await loadFixture(name);
      setSelectedFixture(name);
      setIsCached(false);
      setScanResult(result);
      resetViewPreferences();
      setProgressState(IDLE_PROGRESS);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Failed to load fixture.");
    }
  };

  const handleSelectRecentScan = async (scanId) => {
    closeActiveStream();
    setIsScanning(false);
    setScanError("");
    setWarningsDismissed(false);
    setSelectedFixture("");

    try {
      const result = await fetchScanById(scanId);
      setSelectedRecentId(scanId);
      setIsCached(true);
      setScanResult(result);
      resetViewPreferences();
      setProgressState({
        stage: "done",
        percent: 100,
        message: "Loaded cached scan from history.",
        stats: null,
      });
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Failed to load cached scan.");
    }
  };

  const handleConfirmScan = async (domain) => {
    setPendingAuthDomain(null);
    closeActiveStream();

    setScanError("");
    setWarningsDismissed(false);
    setSelectedFixture("");
    setSelectedRecentId("");
    resetViewPreferences();
    setIsCached(false);
    setIsScanning(true);
    setProgressState({
      stage: "root_discovery",
      percent: 5,
      message: `Initializing passive scan for ${domain}...`,
      stats: null,
    });

    try {
      const startData = await startLiveScan(domain, { forceRefresh });

      if (startData.cached) {
        const cachedResult = await fetchScanById(startData.scan_id);
        setIsScanning(false);
        setIsCached(true);
        setScanResult(cachedResult);
        setProgressState({
          stage: "done",
          percent: 100,
          message: "Served from 24-hour SQLite scan cache.",
          stats: null,
        });
        refreshRecentScans();
        return;
      }

      streamCleanupRef.current = subscribeScanStream(startData.scan_id, {
        onProgress: (ev) => {
          setProgressState((prev) => ({
            stage: ev.stage || prev.stage,
            percent: ev.percent ?? prev.percent,
            message: ev.message || prev.message,
            stats: prev.stats,
          }));
        },
        onStageComplete: (ev) => {
          setProgressState((prev) => ({
            stage: ev.stage || prev.stage,
            percent: ev.percent ?? prev.percent,
            message: `Completed stage: ${ev.stage}`,
            stats: { ...(prev.stats || {}), ...(ev.stats || {}) },
          }));
        },
        onComplete: (ev) => {
          streamCleanupRef.current = null;
          setIsScanning(false);
          setIsCached(Boolean(ev.cached));
          if (ev.result) {
            setScanResult(ev.result);
          }
          setProgressState((prev) => ({
            stage: "done",
            percent: 100,
            message: "Passive recon and risk scoring complete.",
            stats: prev.stats,
          }));
          refreshRecentScans();
        },
        onError: (message) => {
          streamCleanupRef.current = null;
          setIsScanning(false);
          setScanError(message || "Scan failed.");
        },
      });
    } catch (err) {
      setIsScanning(false);
      setProgressState(IDLE_PROGRESS);
      setScanError(err instanceof Error ? err.message : "Failed to start scan.");
    }
  };

  const handleLoadDefaultFixture = () => {
    if (fixtures.length > 0) {
      handleSelectFixture(fixtures[0].name);
    }
  };

  const handleQuickScanExample = () => {
    setDomainInput("example.com");
    setPendingAuthDomain("example.com");
  };

  const isDegradedReconOffline =
    health?.status === "ok" && health?.recon_engine === "unreachable";

  const heroFixtureName =
    fixtures.find((f) => f.name === "leaky_staging_org")?.name ||
    fixtures[0]?.name ||
    "leaky_staging_org";

  return (
    <div className="app-shell">
      <TopBar
        health={health}
        onRefreshHealth={refreshHealth}
        fixtures={fixtures}
        selectedFixture={selectedFixture}
        onSelectFixture={handleSelectFixture}
        recentScans={recentScans}
        selectedRecentId={selectedRecentId}
        onSelectRecentScan={handleSelectRecentScan}
        isBusy={isScanning}
      />

      <ScanControlBar
        domainInput={domainInput}
        onDomainInputChange={setDomainInput}
        forceRefresh={forceRefresh}
        onForceRefreshChange={setForceRefresh}
        isScanning={isScanning}
        onRequestScan={(cleanedDomain) => setPendingAuthDomain(cleanedDomain)}
      />

      {isDegradedReconOffline && (
        <div className="degraded-strip" role="status">
          <span>
            Live Recon Engine offline — Demo Fixtures remain fully available.
          </span>
          <button
            type="button"
            className="btn-compact"
            onClick={() => handleSelectFixture(heroFixtureName)}
            disabled={isScanning || fixtures.length === 0}
          >
            Load Demo Snapshot
          </button>
        </div>
      )}

      <ScanProgressTracker
        isScanning={isScanning}
        stage={progressState.stage}
        percent={progressState.percent}
        message={progressState.message}
        stageStats={progressState.stats}
        isCached={isCached}
        warnings={scanResult?.warnings ?? []}
        warningsDismissed={warningsDismissed}
        onDismissWarnings={() => setWarningsDismissed(true)}
        error={scanError}
        onDismissError={() => setScanError("")}
      />

      {scanResult && (
        <nav className="mobile-view-tabs" aria-label="Mobile workspace view switcher">
          <button
            type="button"
            className={`mobile-view-tab ${mobilePane === "graph" ? "active" : ""}`}
            onClick={() => setMobilePane("graph")}
          >
            Graph ({scanResult.nodes?.length ?? 0})
          </button>
          <button
            type="button"
            className={`mobile-view-tab ${mobilePane === "exposure" ? "active" : ""}`}
            onClick={() => {
              setMobilePane("exposure");
              setSidebarTab("exposure");
            }}
          >
            Exposure ({scanResult.findings?.length ?? 0})
          </button>
          <button
            type="button"
            className={`mobile-view-tab ${mobilePane === "inspector" ? "active" : ""}`}
            onClick={() => {
              setMobilePane("inspector");
              setSidebarTab("inspector");
            }}
          >
            Inspector
            {selectedNodeId && <span className="tab-dot" aria-hidden="true" />}
          </button>
        </nav>
      )}

      <main className={`workspace-main ${scanResult && mobilePane !== "graph" ? "mobile-show-sidebar" : "mobile-show-graph"}`}>
        <ErrorBoundary onReset={handleResetWorkspace}>
          <div className="stage-column">
            {scanResult && (
              <GraphFilterBar
                scanResult={scanResult}
                visibleTypes={visibleTypes}
                onToggleType={handleToggleType}
                riskOnly={riskOnly}
                onToggleRiskOnly={handleToggleRiskOnly}
                onResetFilters={handleResetFilters}
                onSelectSearchResult={(node) => handleJumpToNode(node.id)}
                onExportJSON={handleExportJSON}
                onExportPNG={handleExportPNG}
                isExportingPng={isExportingPng}
                exportNotice={exportNotice}
              />
            )}

            {scanResult ? (
              <FootprintGraph
                scanResult={scanResult}
                isCached={isCached}
                selectedNodeId={selectedNodeId}
                focusRequest={focusRequest}
                onSelectNode={handleSelectNodeFromGraph}
                onOpenInspector={() => {
                  setSidebarTab("inspector");
                  setMobilePane("inspector");
                }}
                visibleTypes={visibleTypes}
                riskOnly={riskOnly}
              />
            ) : (
              <GraphStagePlaceholder
                fixtures={fixtures}
                onSelectFixture={handleSelectFixture}
                onQuickScanExample={handleQuickScanExample}
              />
            )}
          </div>

          <ExposureSidebar
            scanResult={scanResult}
            selectedNodeId={selectedNodeId}
            activeTab={sidebarTab}
            onChangeTab={(tab) => {
              setSidebarTab(tab);
              setMobilePane(tab);
            }}
            onFocusNode={handleFocusFromInspector}
            onJumpToNode={handleJumpToNode}
            onSelectFinding={handleFindingJump}
          />
        </ErrorBoundary>
      </main>

      <AuthGateModal
        isOpen={Boolean(pendingAuthDomain)}
        targetDomain={pendingAuthDomain || ""}
        onCancel={() => setPendingAuthDomain(null)}
        onConfirm={handleConfirmScan}
      />
    </div>
  );
}
