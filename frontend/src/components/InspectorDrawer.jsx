import { useMemo, useState } from "react";
import {
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Crosshair,
  ShieldAlert,
} from "lucide-react";

import { NODE_TYPE_META } from "../utils/graphStyle.js";

const CLOUD_CNAME_HINT = [
  "github.io",
  "herokuapp.com",
  "s3.amazonaws.com",
  "azurewebsites.net",
  "netlify.app",
  "vercel.app",
  "onrender.com",
  "fly.dev",
  "fastly.net",
  "pantheonsite.io",
  "surge.sh",
];

function isExternalCloudCname(cname) {
  if (!cname) return false;
  const lower = String(cname).toLowerCase();
  return CLOUD_CNAME_HINT.some(
    (suffix) => lower === suffix || lower.endsWith(`.${suffix}`),
  );
}

function CopyButton({ value, label = "Copy" }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(String(value ?? ""));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API may be restricted in non-HTTPS contexts
    }
  };

  return (
    <button
      type="button"
      className="copy-btn"
      onClick={handleCopy}
      title={`Copy ${label}`}
    >
      {copied ? <Check size={12} color="#10B981" /> : <Copy size={12} />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

function MetaRow({ label, children }) {
  return (
    <div className="meta-row">
      <span className="meta-key">{label}</span>
      <div className="meta-val">{children}</div>
    </div>
  );
}

function DnsRecordsBlock({ meta }) {
  const [open, setOpen] = useState(false);
  const recordBuckets = [
    ["A", meta.a],
    ["AAAA", meta.aaaa],
    ["MX", meta.mx],
    ["NS", meta.ns],
    ["TXT", meta.txt],
    ["SOA", meta.soa],
  ].filter(([, arr]) => Array.isArray(arr) && arr.length > 0);

  if (recordBuckets.length === 0) return null;

  return (
    <div className="inspector-subblock">
      <button
        type="button"
        className="collapse-toggle"
        onClick={() => setOpen((v) => !v)}
      >
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
        <span>DNS Records ({recordBuckets.reduce((s, [, a]) => s + a.length, 0)})</span>
      </button>
      {open && (
        <div className="dns-records-list">
          {recordBuckets.map(([rtype, values]) => (
            <div key={rtype} className="dns-record-group">
              <span className="dns-rtype mono">{rtype}</span>
              <div className="dns-rvalues">
                {values.map((val, idx) => (
                  <div key={`${rtype}-${idx}`} className="dns-rvalue-row">
                    <span className="mono">{val}</span>
                    <CopyButton value={val} label="" />
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function EntityMetadataSection({ node }) {
  const meta = node.metadata ?? {};

  if (node.type === "domain") {
    return (
      <div className="inspector-section">
        <div className="section-heading">Domain Registration &amp; DNS</div>
        <div className="meta-grid">
          <MetaRow label="Registrar">{meta.registrar || "Unavailable"}</MetaRow>
          <MetaRow label="Created">
            <span className="mono">{meta.created_date || "—"}</span>
          </MetaRow>
          <MetaRow label="Expires">
            <span className="mono">{meta.expires_date || "—"}</span>
          </MetaRow>
          <MetaRow label="DNSSEC">
            <span className={`status-pill ${meta.dnssec ? "pass" : "warn"}`}>
              {meta.dnssec === true ? "Enabled" : meta.dnssec === false ? "Disabled" : "Unknown"}
            </span>
          </MetaRow>
          <MetaRow label="Email Security">
            <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
              <span className={`status-pill ${meta.has_spf ? "pass" : "fail"}`}>
                SPF: {meta.has_spf ? "Pass" : "Missing"}
              </span>
              <span className={`status-pill ${meta.has_dmarc ? "pass" : "fail"}`}>
                DMARC: {meta.has_dmarc ? "Pass" : "Missing"}
              </span>
            </div>
          </MetaRow>
        </div>
        <DnsRecordsBlock meta={meta} />
      </div>
    );
  }

  if (node.type === "subdomain") {
    const cname = meta.cname || (Array.isArray(meta.cnames) ? meta.cnames[0] : null);
    const cloudCname = isExternalCloudCname(cname);
    return (
      <div className="inspector-section">
        <div className="section-heading">Subdomain Attribution</div>
        <div className="meta-grid">
          <MetaRow label="Status">
            <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
              <span className={`status-pill ${meta.is_live ? "pass" : "warn"}`}>
                {meta.is_live ? "Live" : "Unresolved"}
              </span>
              {meta.source && (
                <span className="status-pill neutral mono">{meta.source}</span>
              )}
            </div>
          </MetaRow>
          {cname && (
            <MetaRow label="CNAME">
              <span className={`mono ${cloudCname ? "highlight-warn" : ""}`}>
                {cname}
              </span>
            </MetaRow>
          )}
          {Array.isArray(meta.ips) && meta.ips.length > 0 && (
            <MetaRow label="Resolved IPs">
              <span className="mono">{meta.ips.join(", ")}</span>
            </MetaRow>
          )}
          {meta.http_status !== undefined && meta.http_status !== null && (
            <MetaRow label="HTTP Status">
              <span className="mono">{meta.http_status}</span>
            </MetaRow>
          )}
          {Array.isArray(meta.flags) && meta.flags.length > 0 && (
            <MetaRow label="Flags">
              <div style={{ display: "flex", gap: "0.3rem", flexWrap: "wrap" }}>
                {meta.flags.map((flag) => (
                  <span key={flag} className="risk-badge risk-high">
                    {flag}
                  </span>
                ))}
              </div>
            </MetaRow>
          )}
        </div>
      </div>
    );
  }

  if (node.type === "ip") {
    return (
      <div className="inspector-section">
        <div className="section-heading">IP Address Details</div>
        <div className="meta-grid">
          <MetaRow label="Version">
            <span className="mono">{meta.version === 6 ? "IPv6" : "IPv4"}</span>
          </MetaRow>
          <MetaRow label="Country">{meta.country || "Unknown"}</MetaRow>
          <MetaRow label="BGP Prefix">
            <span className="mono">{meta.prefix || "—"}</span>
          </MetaRow>
          <MetaRow label="CDN / Edge">
            <span className={`status-pill ${meta.is_cdn ? "pass" : "neutral"}`}>
              {meta.is_cdn ? "CDN / Edge Proxy" : "Direct / Origin"}
            </span>
          </MetaRow>
        </div>
      </div>
    );
  }

  if (node.type === "hosting") {
    return (
      <div className="inspector-section">
        <div className="section-heading">Hosting &amp; ASN Attribution</div>
        <div className="meta-grid">
          <MetaRow label="ASN">
            <span className="status-pill neutral mono">{meta.asn || "N/A"}</span>
          </MetaRow>
          <MetaRow label="Organization">{meta.org || "Unknown"}</MetaRow>
          <MetaRow label="Country">{meta.country || "Unknown"}</MetaRow>
          <MetaRow label="Provider Type">
            <span className={`status-pill ${meta.is_cdn ? "pass" : "neutral"}`}>
              {meta.is_cdn ? "CDN / WAF Provider" : "Cloud / Hosting Network"}
            </span>
          </MetaRow>
        </div>
      </div>
    );
  }

  if (node.type === "ssl_cert") {
    const days = meta.days_until_expiry;
    let expiryClass = "pass";
    if (meta.is_expired || (typeof days === "number" && days < 14)) {
      expiryClass = "fail";
    } else if (typeof days === "number" && days <= 30) {
      expiryClass = "warn";
    }

    const sans = Array.isArray(meta.san_domains) ? meta.san_domains : [];

    return (
      <div className="inspector-section">
        <div className="section-heading">TLS Certificate Metadata</div>
        <div className="meta-grid">
          <MetaRow label="Subject CN">
            <span className="mono">{meta.subject_cn || "—"}</span>
          </MetaRow>
          <MetaRow label="Issuer">
            <span>{meta.issuer_cn || meta.issuer_org || "Unknown"}</span>
          </MetaRow>
          <MetaRow label="Protocol / Cipher">
            <span className="mono">
              {[meta.protocol_version, meta.cipher_suite].filter(Boolean).join(" · ") || "—"}
            </span>
          </MetaRow>
          <MetaRow label="Validity">
            <div style={{ display: "flex", flexDirection: "column", gap: "0.25rem" }}>
              <span className="mono" style={{ fontSize: "0.72rem" }}>
                {meta.valid_from ? meta.valid_from.slice(0, 10) : "—"} →{" "}
                {meta.valid_to ? meta.valid_to.slice(0, 10) : "—"}
              </span>
              {typeof days === "number" && (
                <span className={`status-pill ${expiryClass}`} style={{ alignSelf: "flex-start" }}>
                  {meta.is_expired ? `Expired (${days}d)` : `${days} days remaining`}
                </span>
              )}
            </div>
          </MetaRow>
          <MetaRow label="Trust">
            <div style={{ display: "flex", gap: "0.35rem", flexWrap: "wrap" }}>
              <span className={`status-pill ${meta.is_trusted ? "pass" : "fail"}`}>
                {meta.is_trusted ? "Trusted CA" : "Untrusted"}
              </span>
              {meta.is_self_signed && (
                <span className="status-pill fail">Self-Signed</span>
              )}
            </div>
          </MetaRow>
        </div>
        {sans.length > 0 && (
          <div className="inspector-subblock">
            <div className="section-heading" style={{ marginBottom: "0.35rem" }}>
              SAN Domains ({sans.length})
            </div>
            <div className="san-scroll-box mono">
              {sans.map((san) => (
                <div key={san}>{san}</div>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  }

  if (node.type === "technology") {
    const versions = Array.isArray(meta.versions_seen) ? meta.versions_seen : [];
    return (
      <div className="inspector-section">
        <div className="section-heading">Technology Fingerprint</div>
        <div className="meta-grid">
          <MetaRow label="Category">
            <span className="status-pill neutral">{meta.category || "Web Stack"}</span>
          </MetaRow>
          <MetaRow label="Versions">
            <span className="mono">{versions.length > 0 ? versions.join(", ") : "Not exposed"}</span>
          </MetaRow>
          <MetaRow label="Confidence">{meta.confidence || "high"}</MetaRow>
          <MetaRow label="Evidence">
            <span className="mono">{meta.evidence || "—"}</span>
          </MetaRow>
        </div>
      </div>
    );
  }

  return (
    <div className="inspector-section">
      <div className="section-heading">Registrar Details</div>
      <div className="meta-grid">
        <MetaRow label="Name">{meta.name || node.label}</MetaRow>
        <MetaRow label="Source">{meta.source || "rdap"}</MetaRow>
      </div>
    </div>
  );
}

export default function InspectorDrawer({
  scanResult,
  node,
  onFocusNode,
  onJumpToNode,
}) {
  const [rawOpen, setRawOpen] = useState(false);

  const nodeFindings = useMemo(() => {
    if (!node || !scanResult?.findings) return [];
    return scanResult.findings.filter((f) => f.node_id === node.id);
  }, [scanResult, node]);

  const groupedNeighbors = useMemo(() => {
    if (!node || !scanResult?.edges || !scanResult?.nodes) return [];
    const nodeMap = new Map(scanResult.nodes.map((n) => [n.id, n]));
    const groups = new Map();

    for (const edge of scanResult.edges) {
      const src = typeof edge.source === "object" ? edge.source.id : edge.source;
      const tgt = typeof edge.target === "object" ? edge.target.id : edge.target;
      let neighborId = null;
      let direction = "out";

      if (src === node.id) {
        neighborId = tgt;
        direction = "out";
      } else if (tgt === node.id) {
        neighborId = src;
        direction = "in";
      }

      if (!neighborId) continue;
      const neighbor = nodeMap.get(neighborId);
      if (!neighbor) continue;

      if (!groups.has(edge.relation)) {
        groups.set(edge.relation, []);
      }
      groups.get(edge.relation).push({ neighbor, direction });
    }

    return Array.from(groups.entries());
  }, [scanResult, node]);

  if (!node) {
    return (
      <div className="inspector-empty">
        <ShieldAlert size={26} color="#64748B" style={{ marginBottom: "0.55rem" }} />
        <p>
          Click any node on the graph or search above to inspect its DNS, TLS,
          hosting, or tech details.
        </p>
      </div>
    );
  }

  const typeMeta = NODE_TYPE_META[node.type] || NODE_TYPE_META.registrar;

  return (
    <div className="inspector-scroll">
      {/* Header */}
      <div className="inspector-header">
        <div className="inspector-badges">
          <span
            className="entity-type-badge"
            style={{
              borderColor: typeMeta.fill,
              color: typeMeta.fill,
              backgroundColor: "rgba(15, 23, 42, 0.9)",
            }}
          >
            {typeMeta.label}
          </span>
          <span className={`risk-badge risk-${node.risk}`}>{node.risk}</span>
        </div>

        <div className="inspector-title mono">{node.label}</div>

        <div className="inspector-actions">
          <CopyButton value={node.label} label="Copy" />
          <button
            type="button"
            className="copy-btn"
            onClick={() => onFocusNode(node.id)}
            title="Center camera on this node"
          >
            <Crosshair size={12} />
            <span>Focus on Graph</span>
          </button>
        </div>
      </div>

      {/* Node-Specific Findings */}
      {nodeFindings.length > 0 && (
        <div className="inspector-section">
          <div className="section-heading">
            Node Findings ({nodeFindings.length})
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
            {nodeFindings.map((f) => (
              <div key={f.id} className="inspector-finding-box">
                <div className="finding-top">
                  <span className={`risk-badge risk-${f.severity}`}>{f.severity}</span>
                  <span className="finding-points">+{f.points} pts</span>
                </div>
                <div className="finding-title">{f.title}</div>
                <div className="finding-desc">{f.description}</div>
                <div className="finding-remediation">
                  <strong>Remediation:</strong> {f.remediation}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Entity-Specific Metadata */}
      <EntityMetadataSection node={node} />

      {/* Connected 1-Hop Jump List */}
      <div className="inspector-section">
        <div className="section-heading">Connected Relationships</div>
        {groupedNeighbors.length === 0 ? (
          <p style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
            No connected edges for this node.
          </p>
        ) : (
          <div className="neighbor-groups">
            {groupedNeighbors.map(([relation, items]) => (
              <div key={relation} className="neighbor-group">
                <div className="neighbor-relation mono">{relation}</div>
                <div className="neighbor-chips">
                  {items.map(({ neighbor, direction }) => {
                    const nMeta =
                      NODE_TYPE_META[neighbor.type] || NODE_TYPE_META.registrar;
                    return (
                      <button
                        key={`${relation}-${direction}-${neighbor.id}`}
                        type="button"
                        className="neighbor-chip"
                        onClick={() => onJumpToNode(neighbor.id)}
                        title={`Inspect ${neighbor.label}`}
                      >
                        <span
                          className="kpi-dot"
                          style={{ backgroundColor: nMeta.fill, flexShrink: 0 }}
                        />
                        <span className="mono neighbor-dir">
                          {direction === "out" ? "→" : "←"}
                        </span>
                        <span className="mono neighbor-chip-label">
                          {neighbor.label}
                        </span>
                        <ArrowRight size={11} style={{ opacity: 0.6, flexShrink: 0 }} />
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Raw Metadata JSON Toggle */}
      <div className="inspector-section" style={{ borderBottom: "none" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <button
            type="button"
            className="collapse-toggle"
            onClick={() => setRawOpen((v) => !v)}
          >
            {rawOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            <span>View Raw JSON</span>
          </button>
          {rawOpen && (
            <CopyButton value={JSON.stringify(node, null, 2)} label="Copy JSON" />
          )}
        </div>

        {rawOpen && (
          <pre className="raw-json-pre mono">
            {JSON.stringify(node, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
