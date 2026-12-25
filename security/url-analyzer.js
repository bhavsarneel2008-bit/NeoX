/**
 * NeoX local URL analyzer.
 * This is heuristic inspection only; it does not query a reputation database.
 */
const KNOWN_BRANDS = [
  { name: "PayPal", labels: ["paypal"], domains: ["paypal.com"] },
  { name: "Google", labels: ["google", "gmail"], domains: ["google.com", "google.co.in", "gmail.com"] },
  { name: "Microsoft", labels: ["microsoft", "outlook", "office365"], domains: ["microsoft.com", "live.com", "outlook.com", "office.com"] },
  { name: "Apple", labels: ["apple", "icloud"], domains: ["apple.com", "icloud.com"] },
  { name: "Amazon", labels: ["amazon"], domains: ["amazon.com", "amazon.in", "amazonaws.com"] },
  { name: "Visa", labels: ["visa"], domains: ["visa.com"] },
  { name: "Mastercard", labels: ["mastercard"], domains: ["mastercard.com"] },
  { name: "State Bank of India", labels: ["sbi"], domains: ["sbi.co.in", "onlinesbi.sbi"] },
  { name: "HDFC Bank", labels: ["hdfc", "hdfcbank"], domains: ["hdfcbank.com"] },
  { name: "ICICI Bank", labels: ["icici"], domains: ["icicibank.com"] },
  { name: "Paytm", labels: ["paytm"], domains: ["paytm.com"] },
  { name: "PhonePe", labels: ["phonepe"], domains: ["phonepe.com"] }
];

function isIpLiteral(hostname) {
  if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
  const parts = hostname.split(".");
  return parts.length === 4 && parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const value = Number(part);
    return value >= 0 && value <= 255;
  });
}

function isOfficialHost(hostname, domains) {
  return domains.some((domain) => hostname === domain || hostname.endsWith("." + domain));
}

function looksLikeBrandImpersonation(hostname) {
  const labels = hostname.split(".");
  for (const brand of KNOWN_BRANDS) {
    if (isOfficialHost(hostname, brand.domains)) continue;
    const suspiciousLabel = labels.some((label) =>
      brand.labels.some((token) =>
        label === token ||
        label.startsWith(token + "-") ||
        label.endsWith("-" + token)
      )
    );
    if (suspiciousLabel) return brand.name;
  }
  return null;
}

function emptyResult(status, summary) {
  return {
    status,
    summary,
    riskScore: 0,
    riskLevel: "unknown",
    signals: [],
    assessmentType: "local-heuristics-only",
    reputationChecked: false
  };
}

/**
 * Analyze a URL without network access or collecting page contents.
 * Scores are prioritization signals, not probabilities of compromise.
 */
export function analyzeUrl(input) {
  if (typeof input !== "string" || input.trim().length === 0 || input.length > 4096) {
    return emptyResult("invalid", "The URL is missing or exceeds the supported length.");
  }

  let parsed;
  try {
    parsed = new URL(input.trim());
  } catch {
    return emptyResult("invalid", "The current address could not be parsed as a URL.");
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return emptyResult("unsupported", "This page is not a standard HTTP or HTTPS website.");
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) return emptyResult("invalid", "The URL does not contain a usable hostname.");

  const signals = [];
  let riskScore = 0;
  const addSignal = (id, title, detail, points, severity) => {
    signals.push({ id, title, detail, severity, points });
    riskScore += points;
  };

  if (parsed.username || parsed.password) {
    addSignal(
      "embedded-credentials",
      "Credentials embedded in URL",
      "The address contains a username or password component. Legitimate sites rarely need credentials in the URL.",
      45,
      "high"
    );
  }

  if (hostname.split(".").some((label) => label.startsWith("xn--"))) {
    addSignal(
      "punycode-host",
      "Internationalized hostname",
      "The hostname contains a punycode label. This can be legitimate, but lookalike characters are sometimes used in impersonation.",
      22,
      "medium"
    );
  }

  if (isIpLiteral(hostname)) {
    addSignal(
      "ip-host",
      "Website uses an IP address",
      "The website is addressed directly by IP rather than a conventional domain. This is unusual for consumer login and payment sites.",
      22,
      "medium"
    );
  }

  if (parsed.protocol === "http:") {
    addSignal(
      "unencrypted-http",
      "Connection uses HTTP",
      "HTTP does not provide transport encryption. Do not enter credentials or payment information on an unencrypted page.",
      18,
      "medium"
    );
  }

  const impersonatedBrand = looksLikeBrandImpersonation(hostname);
  if (impersonatedBrand) {
    addSignal(
      "possible-brand-impersonation",
      "Possible brand impersonation",
      "The hostname contains a " + impersonatedBrand + " brand-like label but is not on the small local list of that brand's known domains. Verify the address independently.",
      38,
      "high"
    );
  }

  const labels = hostname.split(".");
  if (labels.length > 5) {
    addSignal(
      "deep-subdomain",
      "Unusually deep subdomain",
      "The hostname contains many subdomain labels. This is not proof of abuse, but can make the actual registered domain harder to notice.",
      10,
      "low"
    );
  }

  if (parsed.port && !["80", "443"].includes(parsed.port)) {
    addSignal(
      "unusual-port",
      "Non-standard web port",
      "The website uses port " + parsed.port + " rather than the usual HTTP or HTTPS port.",
      10,
      "low"
    );
  }

  riskScore = Math.min(100, riskScore);
  const riskLevel = riskScore >= 60
    ? "high"
    : riskScore >= 35
      ? "elevated"
      : riskScore >= 15
        ? "moderate"
        : "low";

  return {
    status: "analyzed",
    summary: signals.length
      ? signals.length + " local URL risk indicator" + (signals.length === 1 ? "" : "s") + " found."
      : "No obvious URL anomalies were found by local heuristics.",
    hostname,
    origin: parsed.origin,
    protocol: parsed.protocol,
    riskScore,
    riskLevel,
    signals,
    assessmentType: "local-heuristics-only",
    reputationChecked: false,
    limitation: "NeoX has not checked a live threat-intelligence or malware-reputation provider."
  };
}
