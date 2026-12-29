/**
 * In-memory main-frame navigation observer.
 *
 * Observes top-level HTTP(S) navigation events only. Chrome can report
 * repeated onBeforeNavigate events and redirect qualifiers for a navigation;
 * the module correlates those observations in bounded, short-lived memory.
 * This module detects and reports risk; it does not cancel navigation.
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
  if (!Number.isInteger(maxTabs) || maxTabs < 1 ||
      !Number.isInteger(maxHops) || maxHops < 1 ||
      !Number.isFinite(ttlMs) || ttlMs < 1) {
    throw new TypeError("Navigation-monitor bounds must be positive.");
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

    const analyses = [];
    for (const url of boundedChain) {
      try {
        const result = analyze(url);
        if (result && Number.isFinite(result.riskScore)) analyses.push(result);
      } catch {
        // One malformed or failed analysis must not break navigation handling.
      }
    }

    const maxRisk = analyses.reduce(
      (highest, result) => Math.max(highest, result.riskScore),
      0
    );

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
          id: signal.id.slice(0, 100),
          title: typeof signal.title === "string"
            ? signal.title.slice(0, 160)
            : "URL risk indicator",
          severity: typeof signal.severity === "string"
            ? signal.severity.slice(0, 20)
            : "medium"
        });
        if (signals.length >= 8) break;
      }
      if (signals.length >= 8) break;
    }

    const riskLevel = maxRisk >= 60 ? "high" : "elevated";
    const payload = {
      category: "navigation-risk",
      severity: riskLevel,
      title: redirected
        ? "Suspicious redirect chain detected"
        : "Suspicious website navigation detected",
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
    // Chrome may emit onErrorOccurred for an intermediate redirect attempt.
    // Keep the bounded chain until it commits, expires or the tab is removed.
    if (!acceptMainFrame(details)) return false;
    pruneExpired();
    return sessions.has(details.tabId);
  }

  function clearTab(tabId) {
    if (Number.isInteger(tabId)) sessions.delete(tabId);
  }

  function onTabRemoved(tabId) {
    if (Number.isInteger(tabId)) sessions.delete(tabId);
  }

  function clearAll() {
    sessions.clear();
  }

  return Object.freeze({
    onBeforeNavigate,
    onCommitted,
    onErrorOccurred,
    onTabRemoved,
    clearTab,
    clearAll,
    getTrackedTabCount: () => {
      pruneExpired();
      return sessions.size;
    }
  });
}
