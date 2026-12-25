const byId = id => document.getElementById(id);
let latestData = {};
async function request(type, payload = {}) {
  const response = await chrome.runtime.sendMessage({ type, ...payload });
  if (!response || !response.ok) throw new Error(response && response.error ? response.error : "NeoX request failed.");
  return response.data;
}
function renderReports(reports) {
  const container = byId("reports");
  container.replaceChildren();
  if (!reports.length) {
    container.className = "list empty";
    container.textContent = "No page reports recorded yet.";
    return;
  }
  container.className = "list";
  reports.slice(0, 20).forEach(report => {
    const card = document.createElement("article");
    card.className = "report";
    const head = document.createElement("div");
    head.className = "report-head";
    const title = document.createElement("strong");
    title.textContent = report.origin || "Unknown origin";
    const count = document.createElement("span");
    count.className = "meta";
    count.textContent = (report.findings || []).length + " signal(s)";
    head.append(title, count);
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = new Date(report.timestamp).toLocaleString() + (report.pageTitle ? " · " + report.pageTitle : "");
    card.append(head, meta);
    (report.findings || []).forEach(finding => {
      const item = document.createElement("div");
      item.className = "finding";
      const severity = document.createElement("div");
      severity.className = "severity" + (finding.severity === "medium" || finding.severity === "low" ? " medium" : "");
      severity.textContent = finding.severity || "informational";
      const label = document.createElement("strong");
      label.textContent = finding.title || finding.category || "Security signal";
      const detail = document.createElement("p");
      detail.textContent = finding.evidence || "No evidence summary available.";
      item.append(severity, label, detail);
      card.appendChild(item);
    });
    container.appendChild(card);
  });
}
function renderDownloads(downloads) {
  const container = byId("downloads-list");
  container.replaceChildren();
  if (!downloads.length) {
    container.className = "list empty";
    container.textContent = "No downloads recorded yet.";
    return;
  }
  container.className = "list";
  downloads.slice(0, 30).forEach(entry => {
    const card = document.createElement("article");
    card.className = "download";
    const name = document.createElement("strong");
    name.textContent = entry.filename || "Unnamed download";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = "." + (entry.extension || "unknown") + " · " + (entry.sourceHost || "unknown source") + " · " + (entry.state || "unknown state");
    card.append(name, meta);
    (entry.findings || []).forEach(finding => {
      const detail = document.createElement("div");
      detail.className = "finding";
      detail.textContent = finding.title + ": " + finding.evidence;
      card.appendChild(detail);
    });
    if (!(entry.findings || []).length) {
      const note = document.createElement("div");
      note.className = "meta";
      note.textContent = "No file-content scan was performed by NeoX.";
      card.appendChild(note);
    }
    container.appendChild(card);
  });
}
function renderBlocked(domains) {
  const container = byId("blocked-list");
  container.replaceChildren();
  if (!domains.length) {
    container.className = "list empty";
    container.textContent = "No domains blocked.";
    return;
  }
  container.className = "list";
  domains.forEach(domain => {
    const row = document.createElement("div");
    row.className = "blocked";
    const label = document.createElement("strong");
    label.textContent = domain;
    const button = document.createElement("button");
    button.className = "button secondary";
    button.textContent = "Unblock";
    button.addEventListener("click", async () => {
      try { await request("NEOX_UNBLOCK_DOMAIN", { domain }); await loadData(); }
      catch (error) { alert(error.message); }
    });
    row.append(label, button);
    container.appendChild(row);
  });
}
async function loadData() {
  try {
    const data = await request("NEOX_GET_DATA");
    latestData = data || {};
    const reports = Array.isArray(data.siteReports) ? data.siteReports : [];
    const downloads = Array.isArray(data.downloadEvents) ? data.downloadEvents : [];
    const blocked = Array.isArray(data.blockedDomains) ? data.blockedDomains : [];
    byId("report-count").textContent = reports.length;
    byId("signal-count").textContent = reports.reduce((sum, report) => sum + (report.findings || []).length, 0);
    byId("download-count").textContent = downloads.length;
    byId("blocked-count").textContent = blocked.length;
    renderReports(reports);
    renderDownloads(downloads);
    renderBlocked(blocked);
  } catch (error) { console.error("NeoX dashboard data load failed:", error); }
}
byId("refresh-button").addEventListener("click", () => loadData());
byId("block-form").addEventListener("submit", async event => {
  event.preventDefault();
  const domain = byId("domain-input").value.trim();
  try { await request("NEOX_BLOCK_DOMAIN", { domain }); byId("domain-input").value = ""; await loadData(); }
  catch (error) { alert(error.message); }
});
byId("export-button").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(latestData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "neox-security-report.json";
  anchor.click();
  URL.revokeObjectURL(url);
});
loadData();