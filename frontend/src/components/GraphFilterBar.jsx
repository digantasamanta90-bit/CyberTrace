import { useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  FileJson,
  Image as ImageIcon,
  RotateCcw,
  Search,
  SlidersHorizontal,
  X,
} from "lucide-react";

import { ALL_NODE_TYPES, NODE_TYPE_META } from "../utils/graphStyle.js";

const SHORT_LABELS = {
  domain: "Domain",
  subdomain: "Subdomains",
  ip: "IPs",
  hosting: "Hosting",
  ssl_cert: "Certs",
  technology: "Tech",
  registrar: "Registrar",
};

function matchesSearch(node, queryLower) {
  const meta = node.metadata ?? {};
  const fields = [
    node.label,
    node.type,
    node.id,
    meta.asn,
    meta.org,
    meta.cname,
    meta.issuer_cn,
    meta.registrar,
    ...(Array.isArray(meta.cnames) ? meta.cnames : []),
  ];
  return fields.some(
    (val) => typeof val === "string" && val.toLowerCase().includes(queryLower),
  );
}

export default function GraphFilterBar({
  scanResult,
  visibleTypes,
  onToggleType,
  riskOnly,
  onToggleRiskOnly,
  onResetFilters,
  onSelectSearchResult,
  onExportJSON,
  onExportPNG,
  isExportingPng,
  exportNotice,
}) {
  const [query, setQuery] = useState("");
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const searchWrapRef = useRef(null);

  const typeCounts = useMemo(() => {
    const counts = {};
    for (const node of scanResult?.nodes ?? []) {
      counts[node.type] = (counts[node.type] || 0) + 1;
    }
    return counts;
  }, [scanResult]);

  const searchMatches = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return [];
    return (scanResult?.nodes ?? [])
      .filter((n) => matchesSearch(n, trimmed))
      .slice(0, 8);
  }, [scanResult, query]);

  const hasHiddenLayer = ALL_NODE_TYPES.some(
    (t) => t !== "domain" && !visibleTypes.has(t),
  );
  const filtersModified = riskOnly || hasHiddenLayer;
  const activeLayerCount = ALL_NODE_TYPES.filter(
    (t) => t === "domain" || visibleTypes.has(t),
  ).length;

  const handlePickResult = (node) => {
    setDropdownOpen(false);
    setQuery("");
    onSelectSearchResult(node);
  };

  const handleSearchKeyDown = (e) => {
    if (e.key === "Escape") {
      setDropdownOpen(false);
      return;
    }
    if (e.key === "Enter" && searchMatches.length > 0) {
      e.preventDefault();
      handlePickResult(searchMatches[0]);
    }
  };

  return (
    <div className="filter-bar">
      <div
        className={`filter-pills-group ${mobileFiltersOpen ? "mobile-open" : ""}`}
        role="group"
        aria-label="Entity layer filters"
      >
        {ALL_NODE_TYPES.map((type) => {
          const meta = NODE_TYPE_META[type];
          const isRoot = type === "domain";
          const isActive = isRoot || visibleTypes.has(type);
          const count = typeCounts[type] || 0;

          return (
            <button
              key={type}
              type="button"
              className={`layer-pill ${isActive ? "active" : "inactive"} ${isRoot ? "anchor" : ""}`}
              onClick={() => {
                if (!isRoot) onToggleType(type);
              }}
              title={
                isRoot
                  ? "Root domain anchor (always visible)"
                  : `Toggle ${SHORT_LABELS[type]} layer`
              }
            >
              <span className="kpi-dot" style={{ backgroundColor: meta.fill }} />
              <span>{SHORT_LABELS[type]}</span>
              <span className="pill-count mono">{count}</span>
            </button>
          );
        })}

        <button
          type="button"
          className={`layer-pill risk-only-pill ${riskOnly ? "active" : ""}`}
          onClick={onToggleRiskOnly}
          title="Isolate flagged risk paths connected to root domain"
        >
          <AlertTriangle size={12} />
          <span>Flagged Paths</span>
        </button>

        {filtersModified && (
          <button
            type="button"
            className="reset-filter-btn"
            onClick={onResetFilters}
            title="Reset all graph filters"
          >
            <RotateCcw size={12} />
            <span>Reset</span>
          </button>
        )}
      </div>

      <div className="filter-right-group">
        <div className="search-focus-wrap" ref={searchWrapRef}>
          <Search size={13} className="search-focus-icon" />
          <input
            type="text"
            className="search-focus-input"
            placeholder="Search nodes, IPs, tech, ASN..."
            aria-label="Search nodes to focus"
            value={query}
            onFocus={() => setDropdownOpen(true)}
            onBlur={() => {
              setTimeout(() => setDropdownOpen(false), 150);
            }}
            onChange={(e) => {
              setQuery(e.target.value);
              setDropdownOpen(true);
            }}
            onKeyDown={handleSearchKeyDown}
          />
          {query && (
            <button
              type="button"
              className="search-clear-btn"
              aria-label="Clear search"
              onClick={() => {
                setQuery("");
                setDropdownOpen(false);
              }}
            >
              <X size={12} />
            </button>
          )}

          {dropdownOpen && query.trim() && (
            <div className="search-dropdown" role="listbox">
              {searchMatches.length === 0 ? (
                <div className="search-empty">No matching nodes found.</div>
              ) : (
                searchMatches.map((node) => {
                  const meta = NODE_TYPE_META[node.type] || NODE_TYPE_META.registrar;
                  return (
                    <button
                      key={node.id}
                      type="button"
                      className="search-result-item"
                      onMouseDown={(e) => {
                        e.preventDefault();
                        handlePickResult(node);
                      }}
                    >
                      <span
                        className="kpi-dot"
                        style={{ backgroundColor: meta.fill, flexShrink: 0 }}
                      />
                      <span className="search-result-label mono">{node.label}</span>
                      <span className="search-result-type">{meta.label}</span>
                      <span className={`risk-badge risk-${node.risk}`}>{node.risk}</span>
                    </button>
                  );
                })
              )}
            </div>
          )}
        </div>

        <button
          type="button"
          className={`btn-compact mobile-filter-toggle ${filtersModified ? "modified" : ""}`}
          onClick={() => setMobileFiltersOpen((v) => !v)}
          aria-expanded={mobileFiltersOpen}
          title="Toggle entity layer filters"
        >
          <SlidersHorizontal size={14} />
          <span>Filters ({activeLayerCount}/7)</span>
        </button>

        <div className="export-btn-group">
          <button
            type="button"
            className="btn-compact"
            onClick={onExportJSON}
            title="Download full scan report as JSON"
          >
            <FileJson size={14} />
            <span className="export-label-full">Export JSON</span>
            <span className="export-label-short">JSON</span>
          </button>
          <button
            type="button"
            className="btn-compact"
            onClick={onExportPNG}
            disabled={isExportingPng}
            title="Download graph snapshot as PNG"
          >
            <ImageIcon size={14} />
            <span className="export-label-full">
              {isExportingPng ? "Exporting..." : "Export PNG"}
            </span>
            <span className="export-label-short">
              {isExportingPng ? "..." : "PNG"}
            </span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="export-notice" role="status">
          {exportNotice}
        </div>
      )}
    </div>
  );
}
