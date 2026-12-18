import {
  ALL_NODE_TYPES,
  NODE_TYPE_META,
  buildDiamondPath,
  buildHexagonPath,
} from "../utils/graphStyle.js";

function LegendSwatch({ shape, fill }) {
  return (
    <svg width="16" height="16" viewBox="-10 -10 20 20" aria-hidden="true">
      {shape === "hexagon" && <path d={buildHexagonPath(7.5)} fill={fill} />}
      {shape === "diamond" && <path d={buildDiamondPath(6.5)} fill={fill} />}
      {shape === "roundedSquare" && (
        <rect x="-6.5" y="-6.5" width="13" height="13" rx="3" fill={fill} />
      )}
      {shape === "circle" && <circle r="6.5" fill={fill} />}
    </svg>
  );
}

export default function GraphLegend({ typeCounts }) {
  const presentTypes = ALL_NODE_TYPES.filter((type) => (typeCounts[type] || 0) > 0);

  if (presentTypes.length === 0) {
    return null;
  }

  return (
    <div className="graph-legend" aria-label="Entity type legend">
      <div className="legend-grid">
        {presentTypes.map((type) => {
          const meta = NODE_TYPE_META[type];
          return (
            <div key={type} className="legend-item">
              <LegendSwatch shape={meta.shape} fill={meta.fill} />
              <span className="legend-label">{meta.label}</span>
              <span className="legend-count mono">{typeCounts[type]}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
