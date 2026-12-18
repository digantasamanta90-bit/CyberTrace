import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";

export default function AuthGateModal({
  isOpen,
  targetDomain,
  onCancel,
  onConfirm,
}) {
  const [attested, setAttested] = useState(false);

  useEffect(() => {
    if (!isOpen) {
      setAttested(false);
      return undefined;
    }

    const handleKeyDown = (event) => {
      if (event.key === "Escape") {
        onCancel();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onCancel]);

  if (!isOpen) {
    return null;
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-gate-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onCancel();
      }}
    >
      <div className="modal-card">
        <div className="modal-header">
          <ShieldCheck size={22} color="#06B6D4" />
          <h2 id="auth-gate-title" style={{ fontSize: "1.08rem" }}>
            Authorization Attestation
          </h2>
        </div>

        <div className="modal-domain-box">{targetDomain}</div>

        <p className="modal-body-text">
          CyberTrace operates strictly within passive OSINT boundaries: public DNS
          records, RDAP registration metadata, Certificate Transparency logs,
          port-443 TLS certificate metadata, and a single passive HTTP header
          inspection. No port scanning, brute-forcing, or active exploitation is
          performed.
        </p>

        <label className="attestation-box">
          <input
            type="checkbox"
            checked={attested}
            onChange={(e) => setAttested(e.target.checked)}
          />
          <span>
            I confirm that I own this domain or have explicit authorization to
            inspect its public digital footprint.
          </span>
        </label>

        <div className="modal-actions">
          <button type="button" className="btn btn-secondary" onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!attested}
            onClick={() => onConfirm(targetDomain)}
          >
            Start Passive Scan
          </button>
        </div>
      </div>
    </div>
  );
}
