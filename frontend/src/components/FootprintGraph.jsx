import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import * as d3 from "d3";
import { ArrowRight, Layers } from "lucide-react";

import {
  ALL_NODE_TYPES,
  buildDiamondPath,
  buildHexagonPath,
  computeVisibleNodeIds,
  getEdgeDistance,
  getNodeMeta,
  getNodeRadius,
  getRiskRingStyle,
  truncateLabel,
} from "../utils/graphStyle.js";
import GraphLegend from "./GraphLegend.jsx";
import GraphToolbar from "./GraphToolbar.jsx";

const DEFAULT_VISIBLE_TYPES = new Set(ALL_NODE_TYPES);

export default function FootprintGraph({
  scanResult,
  isCached = false,
  selectedNodeId = null,
  focusRequest = null,
  onSelectNode,
  onOpenInspector,
  visibleTypes = DEFAULT_VISIBLE_TYPES,
  riskOnly = false,
}) {
  const containerRef = useRef(null);
  const svgRef = useRef(null);
  const viewportRef = useRef(null);
  const zoomRef = useRef(null);
  const simulationRef = useRef(null);
  const nodeMapRef = useRef(new Map());
  const sizeRef = useRef({ width: 900, height: 600 });

  const nodeSelRef = useRef(null);
  const edgeSelRef = useRef(null);
  const edgeLabelSelRef = useRef(null);
  const applySpotlightRef = useRef(null);

  const selectedNodeIdRef = useRef(selectedNodeId);
  const onSelectNodeRef = useRef(onSelectNode);
  onSelectNodeRef.current = onSelectNode;

  const [tooltip, setTooltip] = useState(null);
  const [mobileLegendOpen, setMobileLegendOpen] = useState(false);

  const activeTypeSet = useMemo(() => {
    if (visibleTypes instanceof Set) return visibleTypes;
    if (Array.isArray(visibleTypes)) return new Set(visibleTypes);
    return DEFAULT_VISIBLE_TYPES;
  }, [visibleTypes]);

  const visibleNodeIds = useMemo(
    () => computeVisibleNodeIds(scanResult, activeTypeSet, riskOnly),
    [scanResult, activeTypeSet, riskOnly],
  );

  const typeCounts = useMemo(() => {
    const counts = {};
    for (const node of scanResult?.nodes ?? []) {
      if (visibleNodeIds.has(node.id)) {
        counts[node.type] = (counts[node.type] || 0) + 1;
      }
    }
    return counts;
  }, [scanResult, visibleNodeIds]);

  const totalVisibleNodes = useMemo(
    () => Object.values(typeCounts).reduce((acc, n) => acc + n, 0),
    [typeCounts],
  );

  const totalVisibleEdges = useMemo(
    () =>
      (scanResult?.edges ?? []).filter(
        (e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target),
      ).length,
    [scanResult, visibleNodeIds],
  );

  const selectedNode = useMemo(
    () => (scanResult?.nodes ?? []).find((n) => n.id === selectedNodeId) ?? null,
    [scanResult, selectedNodeId],
  );

  const handleFitToScreen = useCallback((duration = 450) => {
    const svgEl = svgRef.current;
    const viewportG = viewportRef.current;
    const zoomBehavior = zoomRef.current;
    if (!svgEl || !viewportG || !zoomBehavior) return;

    const bbox = viewportG.node()?.getBBox();
    if (!bbox || bbox.width === 0 || bbox.height === 0) return;

    const { width, height } = sizeRef.current;
    const padding = width < 520 ? 28 : 48;
    const scale = Math.max(
      0.2,
      Math.min(
        1.8,
        Math.min(
          (width - padding * 2) / bbox.width,
          (height - padding * 2) / bbox.height,
        ),
      ),
    );
    const tx = width / 2 - (bbox.x + bbox.width / 2) * scale;
    const ty = height / 2 - (bbox.y + bbox.height / 2) * scale;
    const transform = d3.zoomIdentity.translate(tx, ty).scale(scale);

    if (duration <= 0) {
      d3.select(svgEl).call(zoomBehavior.transform, transform);
    } else {
      d3.select(svgEl)
        .transition()
        .duration(duration)
        .call(zoomBehavior.transform, transform);
    }
  }, []);

  // Effect 1: Build simulation & SVG DOM ONLY when scanResult or visibleNodeIds changes
  useEffect(() => {
    const svgEl = svgRef.current;
    const containerEl = containerRef.current;
    if (!svgEl || !containerEl || !scanResult) {
      return undefined;
    }

    const rect = containerEl.getBoundingClientRect();
    const width = rect.width > 100 ? rect.width : 900;
    const height = rect.height > 100 ? rect.height : 600;
    sizeRef.current = { width, height };

    const svgSel = d3
      .select(svgEl)
      .attr("width", width)
      .attr("height", height);
    svgSel.selectAll("*").remove();

    const nodes = (scanResult.nodes ?? [])
      .filter((n) => visibleNodeIds.has(n.id))
      .map((n) => {
        const clone = { ...n, metadata: { ...(n.metadata ?? {}) }, pinned: false };
        if (clone.type === "domain") {
          clone.x = width / 2;
          clone.y = height / 2;
        }
        return clone;
      });

    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    nodeMapRef.current = nodeMap;

    const edges = (scanResult.edges ?? [])
      .filter((e) => nodeMap.has(e.source) && nodeMap.has(e.target))
      .map((e) => ({ ...e }));

    const adjacencyMap = new Map();
    const degreeMap = new Map();
    for (const n of nodes) {
      adjacencyMap.set(n.id, new Set([n.id]));
      degreeMap.set(n.id, 0);
    }
    for (const e of edges) {
      adjacencyMap.get(e.source)?.add(e.target);
      adjacencyMap.get(e.target)?.add(e.source);
      degreeMap.set(e.source, (degreeMap.get(e.source) || 0) + 1);
      degreeMap.set(e.target, (degreeMap.get(e.target) || 0) + 1);
    }

    const defs = svgSel.append("defs");

    const addMarker = (id, color) => {
      defs
        .append("marker")
        .attr("id", id)
        .attr("viewBox", "0 -5 10 10")
        .attr("refX", 9)
        .attr("refY", 0)
        .attr("markerWidth", 5.5)
        .attr("markerHeight", 5.5)
        .attr("orient", "auto")
        .append("path")
        .attr("d", "M0,-4.5L10,0L0,4.5Z")
        .attr("fill", color);
    };

    addMarker("arrow-default", "#475569");
    addMarker("arrow-active", "#06B6D4");

    const glowFilter = defs
      .append("filter")
      .attr("id", "domain-glow")
      .attr("x", "-40%")
      .attr("y", "-40%")
      .attr("width", "180%")
      .attr("height", "180%");
    glowFilter
      .append("feGaussianBlur")
      .attr("stdDeviation", "3.5")
      .attr("result", "coloredBlur");
    const feMerge = glowFilter.append("feMerge");
    feMerge.append("feMergeNode").attr("in", "coloredBlur");
    feMerge.append("feMergeNode").attr("in", "SourceGraphic");

    const viewportG = svgSel.append("g").attr("class", "graph-viewport");
    viewportRef.current = viewportG;

    const zoomBehavior = d3
      .zoom()
      .scaleExtent([0.2, 4])
      .on("zoom", (event) => {
        viewportG.attr("transform", event.transform);
      });

    zoomRef.current = zoomBehavior;
    svgSel.call(zoomBehavior);

    svgSel.on("click", () => {
      onSelectNodeRef.current?.(null);
    });

    const edgesLayer = viewportG.append("g").attr("class", "edges-layer");
    const edgeLabelsLayer = viewportG.append("g").attr("class", "edge-labels-layer");
    const nodesLayer = viewportG.append("g").attr("class", "nodes-layer");

    const edgeSel = edgesLayer
      .selectAll("line.graph-edge")
      .data(edges, (d) => d.id)
      .join("line")
      .attr("class", "graph-edge")
      .attr("stroke", "#334155")
      .attr("stroke-width", 1.35)
      .attr("stroke-opacity", 0.72)
      .attr("marker-end", "url(#arrow-default)");

    const edgeLabelSel = edgeLabelsLayer
      .selectAll("text.edge-label")
      .data(edges, (d) => d.id)
      .join("text")
      .attr("class", "edge-label")
      .attr("text-anchor", "middle")
      .attr("dy", -4)
      .attr("opacity", 0)
      .text((d) => d.relation);

    edgeSelRef.current = edgeSel;
    edgeLabelSelRef.current = edgeLabelSel;

    const nodeSel = nodesLayer
      .selectAll("g.graph-node")
      .data(nodes, (d) => d.id)
      .join("g")
      .attr("class", "graph-node")
      .style("cursor", "pointer");

    nodeSelRef.current = nodeSel;

    nodeSel
      .append("circle")
      .attr("class", "selection-ring")
      .attr("r", (d) => getNodeRadius(d.type) + 6)
      .attr("fill", "none")
      .attr("stroke", "#06B6D4")
      .attr("stroke-width", 2.2)
      .attr("opacity", 0);

    nodeSel
      .append("circle")
      .attr("class", "pin-ring")
      .attr("r", (d) => getNodeRadius(d.type) + 4)
      .attr("fill", "none")
      .attr("stroke", "#CBD5E1")
      .attr("stroke-width", 1.1)
      .attr("stroke-dasharray", "3 2.5")
      .attr("opacity", 0);

    nodeSel.each(function renderShape(d) {
      const group = d3.select(this);
      const meta = getNodeMeta(d.type);
      const riskStyle = getRiskRingStyle(d.risk);
      const r = meta.radius;

      let shapeEl;
      if (meta.shape === "hexagon") {
        shapeEl = group.append("path").attr("d", buildHexagonPath(r));
      } else if (meta.shape === "diamond") {
        shapeEl = group.append("path").attr("d", buildDiamondPath(r));
      } else if (meta.shape === "roundedSquare") {
        shapeEl = group
          .append("rect")
          .attr("x", -r)
          .attr("y", -r)
          .attr("width", r * 2)
          .attr("height", r * 2)
          .attr("rx", 5);
      } else {
        shapeEl = group.append("circle").attr("r", r);
      }

      shapeEl
        .attr("class", riskStyle.pulse ? "node-shape risk-pulse" : "node-shape")
        .attr("fill", meta.fill)
        .attr("stroke", riskStyle.stroke)
        .attr("stroke-width", riskStyle.strokeWidth);

      if (d.type === "domain") {
        shapeEl.attr("filter", "url(#domain-glow)");
      }

      if (riskStyle.hasWarningDot) {
        group
          .append("circle")
          .attr("class", "risk-warning-dot")
          .attr("cx", r * 0.72)
          .attr("cy", -r * 0.72)
          .attr("r", 4)
          .attr("fill", "#EF4444")
          .attr("stroke", "#0B1120")
          .attr("stroke-width", 1.2);
      }

      group
        .append("text")
        .attr("class", "node-glyph")
        .attr("text-anchor", "middle")
        .attr("dominant-baseline", "central")
        .attr("font-size", meta.glyph.length > 2 ? "7.5px" : "9.5px")
        .text(meta.glyph);

      group
        .append("text")
        .attr("class", "node-label")
        .attr("text-anchor", "middle")
        .attr("y", r + 14)
        .text(truncateLabel(d.label, 24));
    });

    const applySpotlight = (targetId, { showEdgeLabels = false } = {}) => {
      if (!targetId || !nodeMap.has(targetId)) {
        nodeSel.attr("opacity", 1);
        edgeSel
          .attr("stroke", "#334155")
          .attr("stroke-width", 1.35)
          .attr("stroke-opacity", 0.72)
          .attr("marker-end", "url(#arrow-default)");
        edgeLabelSel.attr("opacity", 0);
        return;
      }

      const neighbors = adjacencyMap.get(targetId) ?? new Set([targetId]);

      nodeSel.attr("opacity", (n) => (neighbors.has(n.id) ? 1 : 0.15));

      edgeSel.each(function styleEdge(e) {
        const srcId = typeof e.source === "object" ? e.source.id : e.source;
        const tgtId = typeof e.target === "object" ? e.target.id : e.target;
        const connected = srcId === targetId || tgtId === targetId;

        d3.select(this)
          .attr("stroke", connected ? "#06B6D4" : "#334155")
          .attr("stroke-width", connected ? 2 : 1.1)
          .attr("stroke-opacity", connected ? 0.95 : 0.15)
          .attr("marker-end", connected ? "url(#arrow-active)" : "url(#arrow-default)");
      });

      edgeLabelSel.attr("opacity", (e) => {
        if (!showEdgeLabels) return 0;
        const srcId = typeof e.source === "object" ? e.source.id : e.source;
        const tgtId = typeof e.target === "object" ? e.target.id : e.target;
        return srcId === targetId || tgtId === targetId ? 1 : 0;
      });
    };

    applySpotlightRef.current = applySpotlight;

    const simulation = d3
      .forceSimulation(nodes)
      .force(
        "link",
        d3
          .forceLink(edges)
          .id((d) => d.id)
          .distance((d) => getEdgeDistance(d.relation)),
      )
      .force("charge", d3.forceManyBody().strength(-280).distanceMax(450))
      .force(
        "collide",
        d3.forceCollide().radius((d) => getNodeRadius(d.type) + 22),
      )
      .force("center", d3.forceCenter(width / 2, height / 2))
      .force(
        "x",
        d3.forceX(width / 2).strength((d) => (d.type === "domain" ? 0.3 : 0.04)),
      )
      .force(
        "y",
        d3.forceY(height / 2).strength((d) => (d.type === "domain" ? 0.3 : 0.04)),
      )
      .alphaDecay(0.03);

    simulationRef.current = simulation;

    const updatePositions = () => {
      edgeSel.each(function positionEdge(d) {
        const sx = d.source.x ?? 0;
        const sy = d.source.y ?? 0;
        const tx = d.target.x ?? 0;
        const ty = d.target.y ?? 0;
        const dx = tx - sx;
        const dy = ty - sy;
        const dist = Math.hypot(dx, dy) || 1;
        const sourcePad = getNodeRadius(d.source.type) + 2;
        const targetPad = getNodeRadius(d.target.type) + 6;

        const x1 = sx + (dx * Math.min(dist, sourcePad)) / dist;
        const y1 = sy + (dy * Math.min(dist, sourcePad)) / dist;
        const x2 = sx + (dx * Math.max(0, dist - targetPad)) / dist;
        const y2 = sy + (dy * Math.max(0, dist - targetPad)) / dist;

        d3.select(this)
          .attr("x1", x1)
          .attr("y1", y1)
          .attr("x2", x2)
          .attr("y2", y2);
      });

      edgeLabelSel
        .attr("x", (d) => ((d.source.x ?? 0) + (d.target.x ?? 0)) / 2)
        .attr("y", (d) => ((d.source.y ?? 0) + (d.target.y ?? 0)) / 2);

      nodeSel.attr("transform", (d) => `translate(${d.x ?? 0}, ${d.y ?? 0})`);
    };

    simulation.on("tick", updatePositions);

    if (nodes.length >= 25) {
      simulation.stop();
      for (let i = 0; i < 35; i += 1) {
        simulation.tick();
      }
      updatePositions();
      if (width <= 640) {
        handleFitToScreen(0);
      }
      simulation.alpha(0.35).restart();
    } else if (width <= 640) {
      simulation.stop();
      for (let i = 0; i < 25; i += 1) {
        simulation.tick();
      }
      updatePositions();
      handleFitToScreen(0);
      simulation.alpha(0.2).restart();
    }

    let dragStartX = 0;
    let dragStartY = 0;
    let didDrag = false;

    const dragBehavior = d3
      .drag()
      .on("start", (event, d) => {
        dragStartX = event.x;
        dragStartY = event.y;
        didDrag = false;
        if (!event.active) simulation.alphaTarget(0.25).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on("drag", (event, d) => {
        if (!didDrag && Math.hypot(event.x - dragStartX, event.y - dragStartY) > 3) {
          didDrag = true;
        }
        d.fx = event.x;
        d.fy = event.y;
      })
      .on("end", function onDragEnd(event, d) {
        if (!event.active) simulation.alphaTarget(0);
        if (didDrag) {
          d.pinned = true;
          d.fx = event.x;
          d.fy = event.y;
          d3.select(this).select(".pin-ring").attr("opacity", 0.85);
        } else if (!d.pinned) {
          d.fx = null;
          d.fy = null;
        }
      });

    nodeSel.call(dragBehavior);

    nodeSel.on("dblclick", function onDblClick(event, d) {
      event.stopPropagation();
      d.fx = null;
      d.fy = null;
      d.pinned = false;
      d3.select(this).select(".pin-ring").attr("opacity", 0);
      simulation.alphaTarget(0.15).restart();
      setTimeout(() => {
        if (simulationRef.current === simulation) {
          simulation.alphaTarget(0);
        }
      }, 300);
    });

    nodeSel.on("click", (event, d) => {
      event.stopPropagation();
      onSelectNodeRef.current?.(d.id);
    });

    nodeSel
      .on("mouseenter", (event, d) => {
        applySpotlight(d.id, { showEdgeLabels: true });
        const box = containerEl.getBoundingClientRect();
        const rawX = event.clientX - box.left + 14;
        const rawY = event.clientY - box.top + 14;
        const clampedX = Math.min(Math.max(10, rawX), Math.max(10, box.width - 250));
        const clampedY = Math.min(Math.max(10, rawY), Math.max(10, box.height - 110));
        setTooltip({
          x: clampedX,
          y: clampedY,
          label: d.label,
          typeLabel: getNodeMeta(d.type).label,
          typeColor: getNodeMeta(d.type).fill,
          risk: d.risk,
          connections: degreeMap.get(d.id) || 0,
          pinned: Boolean(d.pinned),
        });
      })
      .on("mousemove", (event) => {
        const box = containerEl.getBoundingClientRect();
        const rawX = event.clientX - box.left + 14;
        const rawY = event.clientY - box.top + 14;
        const clampedX = Math.min(Math.max(10, rawX), Math.max(10, box.width - 250));
        const clampedY = Math.min(Math.max(10, rawY), Math.max(10, box.height - 110));
        setTooltip((prev) => (prev ? { ...prev, x: clampedX, y: clampedY } : null));
      })
      .on("mouseleave", () => {
        setTooltip(null);
        applySpotlight(selectedNodeIdRef.current, { showEdgeLabels: false });
      });

    if (selectedNodeIdRef.current) {
      nodeSel
        .select(".selection-ring")
        .attr("opacity", (d) => (d.id === selectedNodeIdRef.current ? 1 : 0));
      applySpotlight(selectedNodeIdRef.current, { showEdgeLabels: false });
    }

    const resizeObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = entry.contentRect.width;
        const h = entry.contentRect.height;
        if (w > 50 && h > 50) {
          sizeRef.current = { width: w, height: h };
          svgSel.attr("width", w).attr("height", h);
        }
      }
    });
    resizeObserver.observe(containerEl);

    return () => {
      setTooltip(null);
      resizeObserver.disconnect();
      simulation.stop();
    };
  }, [scanResult, visibleNodeIds, handleFitToScreen]);

  // Effect 2: Selection highlighting WITHOUT restarting simulation
  useEffect(() => {
    selectedNodeIdRef.current = selectedNodeId;
    if (!nodeSelRef.current) return;

    nodeSelRef.current
      .select(".selection-ring")
      .attr("opacity", (d) => (d.id === selectedNodeId ? 1 : 0));

    applySpotlightRef.current?.(selectedNodeId, { showEdgeLabels: false });
  }, [selectedNodeId]);

  // Effect 3: Smooth Focus-from-Finding zoom WITHOUT rebuilding simulation
  useEffect(() => {
    if (!focusRequest?.nodeId) return;
    const targetNode = nodeMapRef.current.get(focusRequest.nodeId);
    const svgEl = svgRef.current;
    const zoomBehavior = zoomRef.current;
    if (!targetNode || !svgEl || !zoomBehavior) return;
    if (!Number.isFinite(targetNode.x) || !Number.isFinite(targetNode.y)) return;

    const { width, height } = sizeRef.current;
    const scale = 1.4;
    const transform = d3.zoomIdentity
      .translate(width / 2 - targetNode.x * scale, height / 2 - targetNode.y * scale)
      .scale(scale);

    d3.select(svgEl)
      .transition()
      .duration(550)
      .call(zoomBehavior.transform, transform);
  }, [focusRequest]);

  const handleZoomIn = useCallback(() => {
    if (!svgRef.current || !zoomRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(220)
      .call(zoomRef.current.scaleBy, 1.3);
  }, []);

  const handleZoomOut = useCallback(() => {
    if (!svgRef.current || !zoomRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(220)
      .call(zoomRef.current.scaleBy, 1 / 1.3);
  }, []);

  const handleResetLayout = useCallback(() => {
    const simulation = simulationRef.current;
    if (simulation && nodeSelRef.current) {
      for (const n of simulation.nodes()) {
        n.fx = null;
        n.fy = null;
        n.pinned = false;
      }
      nodeSelRef.current.select(".pin-ring").attr("opacity", 0);
      simulation.alpha(0.65).restart();
    }
    handleFitToScreen(450);
  }, [handleFitToScreen]);

  const modeLabel =
    scanResult?.mode === "fixture" ? "FIXTURE" : isCached ? "CACHED" : "LIVE";
  const modeClass =
    scanResult?.mode === "fixture" ? "fixture" : isCached ? "cached" : "live";

  return (
    <div ref={containerRef} className="graph-stage">
      <svg
        ref={svgRef}
        id="cybertrace-graph-svg"
        className="graph-svg"
        aria-label={`Digital footprint graph for ${scanResult?.target_domain ?? ""}`}
      />

      {/* Top-left compact graph info overlay */}
      <div className="graph-info-overlay">
        <div className="graph-info-top">
          <span className="mono graph-info-domain">{scanResult.target_domain}</span>
          <span className={`mode-badge ${modeClass}`}>{modeLabel}</span>
          <span className="mono graph-info-counts">
            {totalVisibleNodes} nodes · {totalVisibleEdges} edges
          </span>
        </div>
        <div className="graph-info-hint desktop-only-hint">
          Scroll to zoom · Drag to pin · Double-click to unpin
        </div>
        <div className="graph-info-hint mobile-only-hint">
          Pinch to zoom · Drag to pan · Tap node to inspect
        </div>
      </div>

      {/* Bottom-left entity legend (always visible on desktop, toggleable on mobile) */}
      <div className={`legend-wrapper ${mobileLegendOpen ? "mobile-open" : ""}`}>
        <GraphLegend typeCounts={typeCounts} />
      </div>

      <button
        type="button"
        className="mobile-legend-toggle"
        onClick={() => setMobileLegendOpen((v) => !v)}
        aria-expanded={mobileLegendOpen}
        title="Toggle entity legend"
      >
        <Layers size={14} />
        <span>Legend</span>
      </button>

      {/* Mobile selected-node quick-inspect pill */}
      {selectedNode && onOpenInspector && (
        <button
          type="button"
          className="mobile-inspect-pill"
          onClick={onOpenInspector}
        >
          <span
            className="kpi-dot"
            style={{ backgroundColor: getNodeMeta(selectedNode.type).fill }}
          />
          <span className="mono mobile-inspect-label">{selectedNode.label}</span>
          <span className={`risk-badge risk-${selectedNode.risk}`}>
            {selectedNode.risk}
          </span>
          <span className="mobile-inspect-cta">
            Inspect <ArrowRight size={12} />
          </span>
        </button>
      )}

      {/* Bottom-right viewport controls */}
      <GraphToolbar
        onZoomIn={handleZoomIn}
        onZoomOut={handleZoomOut}
        onFitToScreen={() => handleFitToScreen(450)}
        onResetLayout={handleResetLayout}
      />

      {/* Floating hover tooltip */}
      {tooltip && (
        <div
          className="graph-tooltip"
          style={{ left: `${tooltip.x}px`, top: `${tooltip.y}px` }}
        >
          <div className="tooltip-top">
            <span className="tooltip-type" style={{ color: tooltip.typeColor }}>
              {tooltip.typeLabel}
            </span>
            <span className={`risk-badge risk-${tooltip.risk}`}>{tooltip.risk}</span>
          </div>
          <div className="tooltip-label mono">{tooltip.label}</div>
          <div className="tooltip-meta">
            {tooltip.connections} connection{tooltip.connections === 1 ? "" : "s"}
            {tooltip.pinned ? " · Pinned" : ""}
          </div>
        </div>
      )}
    </div>
  );
}
