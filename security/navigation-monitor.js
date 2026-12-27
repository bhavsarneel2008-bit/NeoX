/**
 * In-memory main-frame navigation observer.
 *
 * This helper observes only top-level HTTP(S) navigations, keeps a short-lived,
 * bounded redirect chain in memory and emits origin/host metadata only.
 * It does not cancel a navigation and must not be described as prevention.
 */
export function createNavigationMonitor({
  analyze,
  onAlert,
  now = () => Date.now(),
  maxTabs = 500,
  maxHops = 10,
  ttlMs = 15000
} = {}) {
  if (typeof analyze !== "function" || typeof onAlert !== "function") {
    throw new TypeError("analyze and onAlert callbacks are required.");
  }

  const sessions = new Map();

  function parseWebUrl(value) {
    if (typeof value !== "string" || value.length > 4096) return null;
    try {
      const parsed = new URL(value);
      if (!["http:", "https:"].includes(parsed.protocol)) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  function pruneExpired() {
    const timestamp = now();
    for (const [tabId, session] of sessions) {
      if (timestamp - session.startedAt > ttlMs) sessions.delete(tabId);
    }
    while (sessions.size > maxTabs) {
      const oldest = sessions.keys().next().value;
      sessions.delete(oldest);
    }
  }

  function acceptMainFrame(details) {
    return Boolean(
      details &&
      details.frameId === 0 &&
      Number.isInteger(details.tabId) &&
      details.tabId >= 0
    );
  }

  function onBeforeNavigate(details) {
    if (!acceptMainFrame(details)) return false;
    const parsed = parseWebUrl(details.url);
    if (!parsed) return false;

    pruneExpired();
    const timestamp = now();
    let session = sessions.get(details.tabId);
    if (!session || timestamp - session.startedAt > ttlMs) {
      session = { startedAt: timestamp, urls: [] };
      sessions.set(details.tabId, session);
    }

    if (session.urls[session.urls.length - 1] !== parsed.href) {
      session.urls.push(parsed.href);
      if (session.urls.length > maxHops) session.urls.shift();
    }
    pruneExpired();
    return true;
  }

  async function onCommitted(details) {
    if (!acceptMainFrame(details)) return false;
    const parsed = parseWebUrl(details.url);
    if (!parsed) {
      sessions.delete(details.tabId);
      return false;
    }

    const session = sessions.get(details.tabId);
    sessions.delete(details.tabId);

    const chain = session && now() - session.startedAt <= ttlMs
      ? [...session.urls]
      : [];
    if (chain[chain.length - 1] !== parsed.href) chain.push(parsed.href);
    const boundedChain = chain.slice(-maxHops);

    const analyses = boundedChain.map((url) => {
      try {
        return analyze(url);
      } catch {
        return null;
      }
    }).filter(Boolean);

    const maxRisk = analyses.reduce((highest, result) =>
      Math.max(highest, Number.isFinite(result.riskScore) ? result.riskScore : 0), 0);
    const finalAnalysis = analyses[analyses.length - 1] || analyze(parsed.href);
    const hosts = [];
    for (const url of boundedChain) {
      const item = parseWebUrl(url);
      if (item && hosts[hosts.length - 1] !== item.hostname) hosts.push(item.hostname);
    }

    const qualifiers = Array.isArray(details.transitionQualifiers)
      ? details.transitionQualifiers
      : [];
    const redirectReported = qualifiers.includes("server_redirect") ||
      qualifiers.includes("client_redirect");
    const redirected = hosts.length > 1 || redirectReported;
    const shouldAlert = maxRisk >= 35 || (redirected && maxRisk >= 15);

    if (!shouldAlert) return false;

    const signals = [];
    const seenSignals = new Set();
    for (const result of analyses) {
      for (const signal of Array.isArray(result.signals) ? result.signals : []) {
        if (typeof signal?.id !== "string" || seenSignals.has(signal.id)) continue;
        seenSignals.add(signal.id);
        signals.push({
          id: signal.id,
          title: typeof signal.title === "string" ? signal.title.slice(0, 160) : "URL risk indicator",
          severity: typeof signal.severity === "string" ? signal.severity : "medium"
        });
        if (signals.length >= 8) break;
      }
      if (signals.length >= 8) break;
    }

    const riskLevel = maxRisk >= 60 ? "high" : "elevated";
    const payload = {
      category: "navigation-risk",
      severity: riskLevel,
      title: redirected ? "Suspicious redirect chain detected" : "Suspicious website navigation detected",
      message: redirected
        ? "A top-level navigation passed through multiple website hosts or was marked as a redirect, and at least one URL had local risk indicators."
        : "The committed website address has local URL risk indicators.",
      source: "chrome-webNavigation-local-analysis",
      sourceHost: hosts[0] || parsed.hostname,
      destinationHost: parsed.hostname,
      redirectHops: Math.max(0, hosts.length - 1),
      redirectHosts: hosts.slice(0, 6),
      riskScore: maxRisk,
      riskLevel,
      signals,
      reputationChecked: false,
      fileContentScanned: false
    };

    await onAlert(payload);
    return true;
  }

  function onErrorOccurred(details) {
    if (acceptMainFrame(details)) sessions.delete(details.tabId);
  }

  function onTabRemoved(tabId) {
    if (Number.isInteger(tabId)) sessions.delete(tabId);
  }

  return Object.freeze({
    onBeforeNavigate,
    onCommitted,
    onErrorOccurred,
    onTabRemoved,
    getTrackedTabCount: () => sessions.size
  });
}
