import net from "node:net";

const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const BLOCKED_EXACT_HOSTS = new Set(["localhost", "localhost.localdomain"]);
const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".localdomain"];

/**
 * Normalizes a domain string and enforces strict public FQDN + authorization rules.
 */
export function validateDomain(req, res, next) {
  const { domain, authorized } = req.body ?? {};

  if (authorized !== true) {
    return res.status(400).json({
      error: "Explicit authorization confirmation is required (authorized must be true).",
    });
  }

  if (typeof domain !== "string" || !domain.trim()) {
    return res.status(400).json({
      error: "A valid target domain string is required.",
    });
  }

  let cleaned = domain.trim();
  cleaned = cleaned.replace(SCHEME_RE, "");
  cleaned = cleaned.split(/[/?#]/, 1)[0].trim();
  cleaned = cleaned.replace(/\.+$/, "").toLowerCase();

  if (!cleaned || /[\s@:\[\]]/.test(cleaned)) {
    return res.status(400).json({
      error: "Invalid domain format. Provide a clean FQDN without ports, credentials, or spaces.",
    });
  }

  if (net.isIP(cleaned) !== 0) {
    return res.status(400).json({
      error: "Raw IP addresses are not permitted; provide a public domain name.",
    });
  }

  if (
    BLOCKED_EXACT_HOSTS.has(cleaned) ||
    BLOCKED_SUFFIXES.some((suffix) => cleaned.endsWith(suffix))
  ) {
    return res.status(400).json({
      error: "Local or internal hostnames are not permitted.",
    });
  }

  if (cleaned.length > 253 || !cleaned.includes(".")) {
    return res.status(400).json({
      error: "Domain must be a valid fully qualified domain name (FQDN).",
    });
  }

  const labels = cleaned.split(".");
  const allLabelsValid = labels.every((label) => LABEL_RE.test(label));
  const tldValid = TLD_RE.test(labels[labels.length - 1]);

  if (!allLabelsValid || !tldValid) {
    return res.status(400).json({
      error: "Domain contains invalid labels or top-level domain.",
    });
  }

  req.cleanDomain = cleaned;
  req.validatedDomain = cleaned;
  return next();
}
