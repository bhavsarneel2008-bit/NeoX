const byId = id => document.getElementById(id);
let latestData = {};
async function request(type, payload = {}) {
  const response = await chrome.runtime.sendMessage({ type, ...payload });
  if (!response || !response.ok) throw new Error(response && response.error ? response.error : "NeoX request failed.");
  return response.data;
}
function renderWindowsHealth(health) {
  const container = byId("windows-health");
  container.replaceChildren();
  container.className = "list";
  const defender = health && health.defender ? health.defender : {};
  const firewall = health && health.firewall;
  const rows = [
    ["Microsoft Defender", defender.available ? (defender.antivirusEnabled ? "Antivirus enabled" : "Antivirus disabled") : "Status unavailable"],
    ["Real-time protection", defender.available ? (defender.realTimeProtectionEnabled ? "Enabled" : "Disabled") : "Unknown"],
    ["Behavior monitoring", defender.available ? (defender.behaviorMonitorEnabled ? "Enabled" : "Disabled") : "Unknown"],
    ["IOAV protection", defender.available ? (defender.ioavProtectionEnabled ? "Enabled" : "Disabled") : "Unknown"]
  ];
  if (Array.isArray(firewall)) {
    firewall.forEach(profile => rows.push(["Firewall · " + profile.name, profile.enabled ? "Enabled" : "Disabled"]));
  } else {
    rows.push(["Windows Firewall", "Status unavailable"]);
  }
  rows.forEach(([label, value]) => {
    const row = document.createElement("div");
    row.className = "blocked";
    const title = document.createElement("strong");
    title.textContent = label;
    const status = document.createElement("span");
    status.className = "meta";
    status.textContent = value;
    row.append(title, status);
    container.appendChild(row);
  });
  const meta = document.createElement("div");
  meta.className = "meta";
  meta.textContent = "Checked at " + new Date(health.checkedAt).toLocaleString() + ". Defender scan submission does not mean the scan has completed.";
  container.appendChild(meta);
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
    const scanButton = document.createElement("button");
    scanButton.className = "button secondary";
    scanButton.textContent = "Request Defender scan";
    scanButton.disabled = entry.state !== "complete";
    scanButton.addEventListener("click", async () => {
      scanButton.disabled = true;
      scanButton.textContent = "Submitting…";
      try {
        const result = await request("NEOX_REQUEST_DEFENDER_SCAN", { downloadId: entry.id });
        scanButton.textContent = "Scan request submitted";
        const note = document.createElement("div");
        note.className = "meta";
        note.textContent = result.note || "Defender accepted the request; review Windows Security for completion and results.";
        card.appendChild(note);
      } catch (error) {
        scanButton.disabled = false;
        scanButton.textContent = "Retry Defender scan";
        alert(error.message);
      }
    });
    card.appendChild(scanButton);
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
byId("windows-health-button").addEventListener("click", async () => {
  const button = byId("windows-health-button");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const health = await request("NEOX_GET_WINDOWS_HEALTH");
    renderWindowsHealth(health);
  } catch (error) {
    const container = byId("windows-health");
    container.className = "list empty";
    container.textContent = error.message + " Install and register NeoX Sentinel using windows/Install-NeoXSentinel.ps1, then restart Chrome.";
  } finally {
    button.disabled = false;
    button.textContent = "Check Windows security";
  }
});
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