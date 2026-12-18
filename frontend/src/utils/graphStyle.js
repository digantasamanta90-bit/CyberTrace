export const ALL_NODE_TYPES = [
  "domain",
  "subdomain",
  "ip",
  "hosting",
  "ssl_cert",
  "technology",
  "registrar",
];

export const NODE_TYPE_META = {
  domain: {
    label: "Domain",
    shape: "circle",
    radius: 24,
    fill: "#06B6D4",
    glyph: "D",
  },
  subdomain: {
    label: "Subdomain",
    shape: "circle",
    radius: 14,
    fill: "#6366F1",
    glyph: "SUB",
  },
  ip: {
    label: "IP Address",
    shape: "circle",
    radius: 12,
    fill: "#F59E0B",
    glyph: "IP",
  },
  hosting: {
    label: "Hosting / ASN",
    shape: "hexagon",
    radius: 18,
    fill: "#10B981",
    glyph: "ASN",
  },
  ssl_cert: {
    label: "SSL Cert",
    shape: "diamond",
    radius: 13,
    fill: "#A855F7",
    glyph: "TLS",
  },
  technology: {
    label: "Technology",
    shape: "roundedSquare",
    radius: 11,
    fill: "#14B8A6",
    glyph: "T",
  },
  registrar: {
    label: "Registrar",
    shape: "circle",
    radius: 13,
    fill: "#94A3B8",
    glyph: "REG",
  },
};

export const EDGE_DISTANCES = {
  USES_TECH: 65,
  SECURED_BY: 75,
  HAS_RECORD: 85,
  REGISTERED_WITH: 90,
  RESOLVES_TO: 90,
  CNAME_TO: 95,
  HAS_SUBDOMAIN: 115,
  HOSTED_BY: 120,
};

export function getNodeMeta(type) {
  return NODE_TYPE_META[type] || NODE_TYPE_META.registrar;
}

export function getNodeRadius(type) {
  return getNodeMeta(type).radius;
}

export function getEdgeDistance(relation) {
  return EDGE_DISTANCES[relation] ?? 95;
}

export function getRiskRingStyle(risk) {
  switch (risk) {
    case "critical":
      return {
        stroke: "#EF4444",
        strokeWidth: 3,
        hasWarningDot: true,
        pulse: true,
      };
    case "high":
      return {
        stroke: "#EF4444",
        strokeWidth: 2.5,
        hasWarningDot: true,
        pulse: false,
      };
    case "medium":
      return {
        stroke: "#F59E0B",
        strokeWidth: 2,
        hasWarningDot: false,
        pulse: false,
      };
    default:
      return {
        stroke: "#0F172A",
        strokeWidth: 1.5,
        hasWarningDot: false,
        pulse: false,
      };
  }
}

export function truncateLabel(label, maxLength = 24) {
  const text = String(label ?? "");
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength - 3)}...`;
}

export function buildHexagonPath(radius) {
  const points = [];
  for (let i = 0; i < 6; i += 1) {
    const angle = (Math.PI / 3) * i - Math.PI / 6;
    const x = Math.cos(angle) * radius;
    const y = Math.sin(angle) * radius;
    points.push(`${x.toFixed(2)},${y.toFixed(2)}`);
  }
  return `M${points.join("L")}Z`;
}

export function buildDiamondPath(radius) {
  const r = radius * 1.15;
  return `M0,${-r.toFixed(2)}L${r.toFixed(2)},0L0,${r.toFixed(2)}L${-r.toFixed(2)},0Z`;
}

/**
 * Compute visible node IDs given active entity type layers and Flagged Paths mode.
 */
export function computeVisibleNodeIds(scanResult, visibleTypes, riskOnly = false) {
  const nodes = scanResult?.nodes ?? [];
  const edges = scanResult?.edges ?? [];
  const typeSet =
    visibleTypes instanceof Set ? visibleTypes : new Set(visibleTypes || ALL_NODE_TYPES);

  if (!riskOnly) {
    return new Set(
      nodes
        .filter((n) => n.type === "domain" || typeSet.has(n.type))
        .map((n) => n.id),
    );
  }

  const flaggedNonDomainIds = new Set(
    nodes
      .filter((n) => n.type !== "domain" && n.risk !== "info")
      .map((n) => n.id),
  );

  const keepIds = new Set(
    nodes.filter((n) => n.type === "domain").map((n) => n.id),
  );

  for (const id of flaggedNonDomainIds) {
    keepIds.add(id);
  }

  // Add 1-hop neighbors of flagged nodes so attack paths stay connected to root
  for (const edge of edges) {
    const src = typeof edge.source === "object" ? edge.source.id : edge.source;
    const tgt = typeof edge.target === "object" ? edge.target.id : edge.target;
    if (flaggedNonDomainIds.has(src)) keepIds.add(tgt);
    if (flaggedNonDomainIds.has(tgt)) keepIds.add(src);
  }

  return new Set(
    nodes
      .filter((n) => n.type === "domain" || (keepIds.has(n.id) && typeSet.has(n.type)))
      .map((n) => n.id),
  );
}
