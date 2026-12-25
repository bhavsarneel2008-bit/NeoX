const byId = id => document.getElementById(id);
let activeTab = null;
let activeDomain = null;
async function sendMessage(message) { return chrome.runtime.sendMessage(message); }
function setStatus(kind, title, detail) {
  byId("status-dot").className = "status-dot" + (kind ? " " + kind : "");
  byId("status-title").textContent = title;
  byId("status-detail").textContent = detail;
}
async function refreshPageStatus() {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  activeTab = tabs[0] || null;
  if (!activeTab || !activeTab.url) {
    byId("page-host").textContent = "Unavailable";
    setStatus("", "Page not accessible", "Chrome restricts extensions on some internal and protected pages.");
    return;
  }
  let url;
  try { url = new URL(activeTab.url); } catch (_) {
    byId("page-host").textContent = "Restricted browser page";
    setStatus("", "Page not accessible", "NeoX cannot inspect Chrome internal pages or browser-store pages.");
    return;
  }
  activeDomain = (url.protocol === "http:" || url.protocol === "https:") ? url.hostname : null;
  byId("page-host").textContent = activeDomain || "Restricted page";
  byId("block-button").disabled = !activeDomain;
  try {
    const response = await chrome.tabs.sendMessage(activeTab.id, { type: "NEOX_GET_STATUS" });
    if (!response || !response.ok) throw new Error("No page response");
    const result = response.data;
    const summary = result.summary;
    byId("finding-count").textContent = summary.count;
    byId("risk-score").textContent = summary.score;
    setStatus(
      summary.status === "critical" || summary.status === "high" ? "high" : summary.status === "caution" ? "warn" : "",
      summary.count ? summary.count + " security signal(s) found" : "No local signals detected",
      "Local page analysis only. This is not a verdict that the website is safe."
    );
  } catch (_) {
    byId("finding-count").textContent = "—";
    byId("risk-score").textContent = "—";
    setStatus("", "Page scan unavailable", "The page may be restricted, still loading, or not yet running the NeoX content scanner.");
  }
  const stored = await sendMessage({ type: "NEOX_GET_DATA" });
  const data = stored && stored.ok ? stored.data : {};
  byId("download-count").textContent = Array.isArray(data.downloadEvents) ? data.downloadEvents.length : 0;
  const blocked = Array.isArray(data.blockedDomains) ? data.blockedDomains : [];
  byId("block-state").textContent = activeDomain && blocked.includes(activeDomain) ? "Domain blocked by NeoX" : "No domain block applied";
  byId("block-button").textContent = activeDomain && blocked.includes(activeDomain) ? "Domain is blocked" : "Block this domain";
  byId("block-button").disabled = !activeDomain || blocked.includes(activeDomain);
}
byId("scan-button").addEventListener("click", () => refreshPageStatus().catch(() => setStatus("", "Scan unavailable", "Try reloading the page.")));
byId("block-button").addEventListener("click", async () => {
  if (!activeDomain) return;
  const response = await sendMessage({ type: "NEOX_BLOCK_DOMAIN", domain: activeDomain });
  if (response && response.ok) {
    setStatus("warn", "Domain added to your blocklist", "NeoX will block top-level navigation and frames for this hostname and its subdomains.");
    await refreshPageStatus();
  } else {
    setStatus("", "Could not block domain", response && response.error ? response.error : "Unknown error.");
  }
});
byId("dashboard-button").addEventListener("click", () => sendMessage({ type: "NEOX_OPEN_DASHBOARD" }));
refreshPageStatus().catch(() => setStatus("", "NeoX unavailable", "Reload the extension from chrome://extensions."));
