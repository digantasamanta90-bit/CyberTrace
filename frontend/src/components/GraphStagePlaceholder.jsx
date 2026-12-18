import { Compass, Play, ShieldAlert, ShieldCheck, Shield } from "lucide-react";

const SHOWCASE_CARDS = [
  {
    name: "leaky_staging_org",
    title: "Leaky Staging Org",
    badge: "High Risk",
    badgeClass: "risk-critical",
    domain: "meridian-labs.example",
    desc: "Dangling CNAME takeover, expired self-signed cert, exposed Jenkins/staging & direct origin IP.",
    Icon: ShieldAlert,
    accent: "#EF4444",
  },
  {
    name: "university_portal",
    title: "University Portal",
    badge: "Moderate",
    badgeClass: "risk-medium",
    domain: "northgate-univ.example",
    desc: "Hybrid campus + CloudFront hosting, exposed test-exam portal, Apache/PHP version leak & missing DMARC.",
    Icon: Shield,
    accent: "#F59E0B",
  },
  {
    name: "saas_cloud_app",
    title: "Hardened SaaS App",
    badge: "Low Risk",
    badgeClass: "risk-low",
    domain: "cloudpulse-app.example",
    desc: "Clean Cloudflare + Vercel Edge footprint with DNSSEC, SPF/DMARC, TLSv1.3, and strict HSTS/CSP.",
    Icon: ShieldCheck,
    accent: "#10B981",
  },
];

export default function GraphStagePlaceholder({
  fixtures = [],
  onSelectFixture,
  onQuickScanExample,
}) {
  const availableNames = new Set(fixtures.map((f) => f.name));
  const fixtureMetaMap = new Map(fixtures.map((f) => [f.name, f]));

  return (
    <div className="stage-pane">
      <div className="empty-stage empty-stage-wide">
        <Compass size={34} color="#06B6D4" style={{ marginBottom: "0.6rem" }} />
        <h2>Explore a Public Digital Footprint</h2>
        <p>
          Enter an authorized domain above to trace passive DNS, subdomains,
          ASN hosting clusters, TLS certificates, and tech fingerprints—or launch
          one of the pre-captured offline showcase datasets below.
        </p>

        <div className="showcase-grid">
          {SHOWCASE_CARDS.map((card) => {
            const meta = fixtureMetaMap.get(card.name);
            const isAvailable = availableNames.size === 0 || availableNames.has(card.name);
            const Icon = card.Icon;

            return (
              <button
                key={card.name}
                type="button"
                className="showcase-card"
                disabled={!isAvailable}
                onClick={() => onSelectFixture?.(card.name)}
              >
                <div className="showcase-top">
                  <Icon size={18} color={card.accent} />
                  <span className={`risk-badge ${card.badgeClass}`}>
                    {card.badge}
                    {meta ? ` · ${meta.exposure_score}/100` : ""}
                  </span>
                </div>
                <div className="showcase-title">{card.title}</div>
                <div className="showcase-domain mono">{card.domain}</div>
                <div className="showcase-desc">{card.desc}</div>
              </button>
            );
          })}
        </div>

        <div className="empty-actions" style={{ marginTop: "1.1rem" }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={onQuickScanExample}
          >
            <Play size={14} />
            <span>Run Live Scan on example.com</span>
          </button>
        </div>
      </div>
    </div>
  );
}
