/**
 * Local analysis of committed main-frame navigation events.
 *
 * Chrome exposes redirect presence through transitionQualifiers on
 * onCommitted. It does not expose a reliable list of intermediate redirect
 * URLs through this API. NeoX therefore scores only the committed destination
 * and never claims to know intermediate hosts.
 *
 * Full URLs are passed transiently to the local analyzer and are not retained
 * or included in the event payload.
 */
export function createNavigationMonitor({ analyze, onAlert } = {}) {
  if (typeof analyze !== "function" || typeof onAlert !== "function") {
    throw new TypeError("analyze and onAlert callbacks are required.");
  }

  async function onCommitted(details) {
    if (!details || details.frameId !== 0 ||
        !Number.isInteger(details.tabId) || details.tabId < 0 ||
        typeof details.url !== "string" || details.url.length === 0 ||
        details.url.length > 4096) {
      return false;
    }

    let parsed;
    try {
      parsed = new URL(details.url);
    } catch {
      return false;
    }
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) return false;

    let analysis;
    try {
      analysis = analyze(details.url);
    } catch {
      return false;
    }
    if (!analysis || typeof analysis !== "object") return false;

    const rawScore = Number.isFinite(analysis.riskScore) ? analysis.riskScore : 0;
    const riskScore = Math.max(0, Math.min(100, rawScore));
    const qualifiers = Array.isArray(details.transitionQualifiers)
      ? details.transitionQualifiers
      : [];
    const redirectDetected = qualifiers.includes("server_redirect") ||
      qualifiers.includes("client_redirect");

    if (!(riskScore >= 35 || (redirectDetected && riskScore >= 15))) return false;

    const signals = [];
    const seen = new Set();
    for (const signal of Array.isArray(analysis.signals) ? analysis.signals : []) {
      if (!signal || typeof signal.id !== "string" || seen.has(signal.id)) continue;
      seen.add(signal.id);
      signals.push({
        id: signal.id.slice(0, 80),
        title: typeof signal.title === "string"
          ? signal.title.slice(0, 160)
          : "URL risk indicator",
        severity: typeof signal.severity === "string"
          ? signal.severity.slice(0, 24)
          : "medium"
      });
      if (signals.length >= 8) break;
    }

    const riskLevel = riskScore >= 60 ? "high" : "elevated";
    await onAlert({
      category: "navigation-risk",
      severity: riskLevel,
      title: redirectDetected
        ? "Redirected navigation has risk indicators"
        : "Suspicious website navigation detected",
      message: redirectDetected
        ? "Chrome reported a redirect during this top-level navigation, and the committed destination has local URL risk indicators."
        : "The committed website address has local URL risk indicators.",
      source: "chrome-webNavigation-local-analysis",
      destinationHost: parsed.hostname,
      redirectDetected,
      riskScore,
      riskLevel,
      signals,
      reputationChecked: false,
      fileContentScanned: false
    });
    return true;
  }

  return Object.freeze({ onCommitted });
}
