/**
 * In-memory main-frame navigation observer.
 * Emits bounded host-level risk metadata only; it does not block navigation.
 * Chrome can report overlapping provisional sequences for one tab, so a
 * process ID is included in the session key when Chrome supplies one.
 */
export function createNavigationMonitor({
  analyze, onAlert, now = () => Date.now(), maxTabs = 500, maxHops = 10, ttlMs = 15000
} = {}) {
  if (typeof analyze !== "function" || typeof onAlert !== "function") {
    throw new TypeError("analyze and onAlert callbacks are required.");
  }
  const sessionLimit = Number.isInteger(maxTabs) && maxTabs > 0 ? Math.min(maxTabs, 5000) : 500;
  const hopLimit = Number.isInteger(maxHops) && maxHops > 0 ? Math.min(maxHops, 50) : 10;
  const sessionTtl = Number.isFinite(ttlMs) && ttlMs >= 1000 ? Math.min(ttlMs, 120000) : 15000;
  const sessions = new Map();

  function parseWebUrl(value) {
    if (typeof value !== "string" || value.length === 0 || value.length > 4096) return null;
    try {
      const parsed = new URL(value);
      return ["http:", "https:"].includes(parsed.protocol) && parsed.hostname ? parsed : null;
    } catch {
      return null;
    }
  }

  function acceptMainFrame(details) {
    return Boolean(details && details.frameId === 0 &&
      Number.isInteger(details.tabId) && details.tabId >= 0);
  }

  function sessionKey(details) {
    const processId = Number.isInteger(details.processId) ? details.processId : "unknown";
    return String(details.tabId) + ":" + String(processId);
  }

  function pruneExpired() {
    const timestamp = now();
    for (const [key, session] of sessions) {
      if (timestamp - session.startedAt > sessionTtl) sessions.delete(key);
    }
    while (sessions.size > sessionLimit) sessions.delete(sessions.keys().next().value);
  }

  function appendUrl(session, parsed) {
    if (session.urls[session.urls.length - 1] !== parsed.href) {
      session.urls.push(parsed.href);
      if (session.urls.length > hopLimit) session.urls.shift();
    }
  }

  function onBeforeNavigate(details) {
    if (!acceptMainFrame(details)) return false;
    const parsed = parseWebUrl(details.url);
    if (!parsed) return false;
    pruneExpired();
    const timestamp = now();
    const key = sessionKey(details);
    let session = sessions.get(key);
    if (!session || timestamp - session.startedAt > sessionTtl) {
      session = {
        tabId: details.tabId,
        processId: Number.isInteger(details.processId) ? details.processId : null,
        startedAt: timestamp,
        urls: []
      };
      sessions.set(key, session);
    }
    appendUrl(session, parsed);
    pruneExpired();
    return true;
  }

  function safeAnalyze(url) {
    try {
      const result = analyze(url);
      return result && typeof result === "object" ? result : null;
    } catch {
      return null;
    }
  }

  async function onCommitted(details) {
    if (!acceptMainFrame(details)) return false;
    const parsed = parseWebUrl(details.url);
    const key = sessionKey(details);
    if (!parsed) {
      sessions.delete(key);
      return false;
    }
    pruneExpired();
    const session = sessions.get(key);
    sessions.delete(key);
    const chain = session && now() - session.startedAt <= sessionTtl ? [...session.urls] : [];
    appendUrl({ urls: chain }, parsed);
    const boundedChain = chain.slice(-hopLimit);
    const analyses = boundedChain.map(safeAnalyze).filter(Boolean);
    const maxRisk = analyses.reduce((highest, result) =>
      Math.max(highest, Number.isFinite(result.riskScore) ? Math.max(0, result.riskScore) : 0), 0);
    const qualifiers = Array.isArray(details.transitionQualifiers) ? details.transitionQualifiers : [];
    const redirectReported = qualifiers.includes("server_redirect") || qualifiers.includes("client_redirect");
    const hosts = [];
    for (const url of boundedChain) {
      const item = parseWebUrl(url);
      if (item && hosts[hosts.length - 1] !== item.hostname) hosts.push(item.hostname);
    }
    const redirected = hosts.length > 1 || redirectReported;
    if (!(maxRisk >= 35 || (redirected && maxRisk >= 15))) return false;

    const signals = [];
    const seenSignals = new Set();
    for (const result of analyses) {
      for (const signal of Array.isArray(result.signals) ? result.signals : []) {
        if (typeof signal?.id !== "string" || seenSignals.has(signal.id)) continue;
        seenSignals.add(signal.id);
        signals.push({
          id: signal.id.slice(0, 80),
          title: typeof signal.title === "string" ? signal.title.slice(0, 160) : "URL risk indicator",
          severity: typeof signal.severity === "string" ? signal.severity.slice(0, 24) : "medium"
        });
        if (signals.length >= 8) break;
      }
      if (signals.length >= 8) break;
    }

    const riskLevel = maxRisk >= 60 ? "high" : "elevated";
    await onAlert({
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
      riskScore: Math.min(100, maxRisk),
      riskLevel,
      signals,
      reputationChecked: false,
      fileContentScanned: false
    });
    return true;
  }

  function onErrorOccurred(details) {
    if (acceptMainFrame(details)) sessions.delete(sessionKey(details));
  }

  function onTabRemoved(tabId) {
    if (!Number.isInteger(tabId)) return;
    for (const [key, session] of sessions) {
      if (session.tabId === tabId) sessions.delete(key);
    }
  }

  return Object.freeze({
    onBeforeNavigate, onCommitted, onErrorOccurred, onTabRemoved,
    getTrackedTabCount: () => sessions.size,
    getTrackedSessionCount: () => sessions.size
  });
}
