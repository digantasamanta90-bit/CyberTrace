import { useState } from "react";
import { Lock, Search } from "lucide-react";

/**
 * Strip scheme, path/query/hash, trailing dots, and whitespace from user domain input.
 */
export function normalizeDomainInput(raw) {
  let cleaned = String(raw ?? "").trim();
  cleaned = cleaned.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
  cleaned = cleaned.split(/[/?#]/, 1)[0].trim();
  cleaned = cleaned.replace(/\.+$/, "").toLowerCase();
  return cleaned;
}

export default function ScanControlBar({
  domainInput,
  onDomainInputChange,
  forceRefresh,
  onForceRefreshChange,
  isScanning,
  onRequestScan,
}) {
  const [validationHint, setValidationHint] = useState("");

  const handleSubmit = (e) => {
    e.preventDefault();
    const cleaned = normalizeDomainInput(domainInput);

    if (!cleaned) {
      setValidationHint("Enter a target domain name (e.g. example.com).");
      return;
    }

    if (
      /[\s@:\[\]]/.test(cleaned) ||
      !cleaned.includes(".") ||
      cleaned === "localhost" ||
      cleaned.endsWith(".local") ||
      cleaned.endsWith(".internal")
    ) {
      setValidationHint("Enter a valid public FQDN (e.g. example.com).");
      return;
    }

    setValidationHint("");
    onDomainInputChange(cleaned);
    onRequestScan(cleaned);
  };

  return (
    <section className="control-bar">
      <form className="scan-form" onSubmit={handleSubmit}>
        <div className="domain-input-wrap">
          <Search className="input-icon" size={16} />
          <input
            type="text"
            className="domain-input"
            placeholder="example.com"
            aria-label="Target domain"
            value={domainInput}
            onChange={(e) => {
              onDomainInputChange(e.target.value);
              if (validationHint) setValidationHint("");
            }}
            disabled={isScanning}
          />
        </div>

        <div className="scan-form-actions">
          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={forceRefresh}
              onChange={(e) => onForceRefreshChange(e.target.checked)}
              disabled={isScanning}
            />
            <span>Bypass Cache</span>
          </label>

          <button type="submit" className="btn btn-primary" disabled={isScanning}>
            {isScanning ? "Scanning..." : "Trace Footprint"}
          </button>
        </div>

        {validationHint && <span className="inline-hint">{validationHint}</span>}
      </form>

      <div className="passive-scope-tag">
        <Lock size={13} />
        <span>100% Passive OSINT &amp; Non-Intrusive Metadata</span>
      </div>
    </section>
  );
}
