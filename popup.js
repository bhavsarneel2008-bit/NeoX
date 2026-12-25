const byId = (id) => document.getElementById(id);
let activeUrl = "";
let currentDomain = "";
let currentSettings = { localUrlAnalysis: true, downloadAlerts: true, pageScanEnabled: true };

async function send(type, payload = {}) {
  return chrome.runtime.sendMessage({ type, ...payload });
}

function hostFromUrl(value) {
  try {
    const parsed = new URL(value);
    return ["http:", "https:"].includes(parsed.protocol) ? parsed.hostname : "";
  } catch {
    return "";
  }
}

function showMessage(message, isError = false) {
  const element = byId("blockMessage");
  element.textContent = message || "";
  element.style.color = isError ? "#ff9292" : "#91a0b9";
}

function addEmpty(list, message) {
  const item = document.createElement("li");
  item.className = "empty";
  item.textContent = message;
  list.appendChild(item);
}

function renderAnalysis(analysis) {
  const siteName = byId("siteName");
  const siteUrl = byId("siteUrl");
  const pill = byId("statusPill");
  const score = byId("riskScore");
  const summary = byId("riskSummary");
  const meter = byId("riskMeter");
  const blockButton = byId("blockCurrentButton");

  if (analysis?.status === "disabled") {
    siteName.textContent = "URL analysis is turned off";
    siteUrl.textContent = "Enable it in NeoX Settings to inspect this address.";
    pill.textContent = "DISABLED";
    pill.className = "status-pill neutral";
    score.textContent = "—";
    summary.textContent = analysis.summary;
    meter.style.width = "0%";
    blockButton.disabled = true;
    return;
  }

  if (!analysis || analysis.status !== "analyzed") {
    siteName.textContent = "Browser page unavailable";
    siteUrl.textContent = analysis?.summary || "Open a standard website to inspect its address.";
    pill.textContent = "NOT ANALYZED";
    pill.className = "status-pill neutral";
    score.textContent = "—";
    summary.textContent = "Local URL analysis is available for HTTP and HTTPS pages.";
    meter.style.width = "0%";
    blockButton.disabled = true;
    return;
  }

  siteName.textContent = analysis.hostname;
  siteUrl.textContent = analysis.origin;
  pill.textContent = analysis.riskLevel.toUpperCase();
  pill.className = "status-pill " + analysis.riskLevel;
  score.textContent = String(analysis.riskScore);
  summary.textContent = analysis.summary;
  meter.style.width = analysis.riskScore + "%";
  meter.style.background = analysis.riskScore >= 60
    ? "#ff7474"
    : analysis.riskScore >= 35
      ? "#f3bd58"
      : "#40d6a0";
  blockButton.disabled = !currentDomain;

  const signals = analysis.signals || [];
  if (signals.length) {
    summary.textContent = signals.map((signal) => signal.title).join(" · ");
  } else {
    summary.textContent = "No obvious URL anomalies detected by local rules.";
  }
}


function renderAiFindings(response) {
  const list = byId("aiFindingList");
  const count = byId("aiFindingCount");
  list.replaceChildren();

  if (!response || !response.ok) {
    count.textContent = "—";
    addEmpty(list, response?.error || "This page does not currently expose the NeoX content scanner.");
    return;
  }

  const findings = Array.isArray(response.findings) ? response.findings : [];
  count.textContent = String(findings.length);

  if (!findings.length) {
    addEmpty(list, "No hidden instruction-like findings were returned by the local heuristic scan.");
    return;
  }

  for (const finding of findings.slice(0, 5)) {
    const row = document.createElement("li");
    row.className = "item-row ai-finding";
    const main = document.createElement("div");
    main.className = "item-main";

    const title = document.createElement("div");
    title.className = "item-title";
    title.textContent = (finding.reasons || []).join(" · ") || finding.title || "Suspicious hidden content";

    const meta = document.createElement("div");
    meta.className = "item-meta";
    meta.textContent = finding.tag ? "Element: " + finding.tag + " · heuristic finding" : (finding.detail || finding.source || "Heuristic finding");

    main.append(title, meta);

    const score = document.createElement("span");
    score.className = "ai-score";
    score.textContent = Number.isFinite(finding.overallRisk) ? finding.overallRisk + "/100" : "—";

    row.append(main, score);
    list.appendChild(row);
  }
}

async function scanAiPage(tabId) {
  const button = byId("scanPageButton");
  if (currentSettings.pageScanEnabled === false) {
    renderAiFindings({ ok: false, error: "Manual AI Sentinel scans are disabled in NeoX Settings." });
    return;
  }
  button.disabled = true;
  button.textContent = "Scanning locally…";

  try {
    const response = await chrome.tabs.sendMessage(tabId, { type: "NEOX_SCAN_PAGE" });
    renderAiFindings(response);
  } catch {
    renderAiFindings({
      ok: false,
      error: "NeoX could not message its content scanner on this tab. Restricted browser pages cannot be scanned."
    });
  } finally {
    button.disabled = false;
    button.textContent = "Scan page content";
  }
}

function renderBlocked(domains) {
  const list = byId("blockedList");
  list.replaceChildren();
  byId("blockedCount").textContent = String(domains.length);

  if (!domains.length) {
    addEmpty(list, "No user-managed domains are blocked.");
    return;
  }

  for (const entry of domains) {
    const row = document.createElement("li");
    row.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-main";
    const title = document.createElement("div");
    title.className = "item-title";
    title.textContent = entry.domain;
    const meta = document.createElement("div");
    meta.className = "item-meta";
    meta.textContent = "Blocked by your local NeoX rule";
    main.append(title, meta);

    const button = document.createElement("button");
    button.className = "remove-button";
    button.type = "button";
    button.textContent = "Remove";
    button.addEventListener("click", async () => {
      const response = await send("NEOX_UNBLOCK_DOMAIN", { domain: entry.domain });
      if (!response?.ok) return showMessage(response?.error || "Could not remove the block rule.", true);
      showMessage(response.message);
      await refresh();
    });
    row.append(main, button);
    list.appendChild(row);
  }
}

function renderEvents(events) {
  const downloads = events.filter((event) => event.category === "browser-download-warning");
  const downloadList = byId("downloadList");
  downloadList.replaceChildren();
  byId("downloadCount").textContent = String(downloads.length);

  if (!downloads.length) addEmpty(downloadList, "No Chrome download danger alerts recorded.");

  for (const event of downloads.slice(0, 4)) {
    const row = document.createElement("li");
    row.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-main";
    const title = document.createElement("div");
    title.className = "item-title";
    title.textContent = event.title || "Chrome download warning";
    const meta = document.createElement("div");
    meta.className = "item-meta";
    meta.textContent = (event.origin || "Unknown source") + " · ." + (event.fileExtension || "unknown") + " · " + (event.currentDangerState || event.danger || "unknown");
    const detail = document.createElement("div");
    detail.className = "item-meta";
    detail.textContent = event.message || "Chrome supplied a download warning. NeoX has not scanned file contents.";
    main.append(title, meta, detail);
    row.appendChild(main);
    downloadList.appendChild(row);
  }

  const eventList = byId("eventsList");
  eventList.replaceChildren();
  if (!events.length) addEmpty(eventList, "No security events recorded yet.");

  for (const event of events.slice(0, 6)) {
    const row = document.createElement("li");
    row.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-main";
    const title = document.createElement("div");
    title.className = "item-title";
    title.textContent = event.message || event.category || "Security event";
    const meta = document.createElement("div");
    meta.className = "item-meta";
    meta.textContent = new Date(event.timestamp).toLocaleString();
    main.append(title, meta);
    row.appendChild(main);
    eventList.appendChild(row);
  }
}

async function refresh() {
  showMessage("");
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  activeUrl = tabs[0]?.url || "";
  currentDomain = hostFromUrl(activeUrl);

  const [analysisResponse, stateResponse] = await Promise.all([
    send("NEOX_ANALYZE_URL", { url: activeUrl }),
    send("NEOX_GET_STATE")
  ]);

  if (analysisResponse?.ok) renderAnalysis(analysisResponse.analysis);
  else renderAnalysis(null);

  if (stateResponse?.ok) {
    currentSettings = {
      localUrlAnalysis: stateResponse.settings?.localUrlAnalysis !== false,
      downloadAlerts: stateResponse.settings?.downloadAlerts !== false,
      pageScanEnabled: stateResponse.settings?.pageScanEnabled !== false
    };
    byId("scanPageButton").disabled = currentSettings.pageScanEnabled === false;
    byId("scanPageButton").title = currentSettings.pageScanEnabled === false
      ? "Manual page scans are disabled in NeoX Settings"
      : "Scan this page locally";
    renderBlocked(stateResponse.blockedDomains || []);
    renderEvents(stateResponse.securityEvents || []);
    if ((stateResponse.unreadDownloadAlerts || 0) > 0) {
      await send("NEOX_MARK_DOWNLOAD_ALERTS_READ");
    }
  } else {
    showMessage(stateResponse?.error || "Could not load NeoX state.", true);
  }
}


byId("settingsButton").addEventListener("click", () => {
  void chrome.runtime.openOptionsPage();
});

byId("scanPageButton").addEventListener("click", async () => {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  if (Number.isInteger(tabs[0]?.id)) await scanAiPage(tabs[0].id);
  else renderAiFindings({ ok: false, error: "No active browser tab is available." });
});

byId("refreshButton").addEventListener("click", () => {
  void refresh().catch((error) => showMessage(error.message, true));
});

byId("blockCurrentButton").addEventListener("click", async () => {
  if (!currentDomain) return;
  const response = await send("NEOX_BLOCK_DOMAIN", { domain: currentDomain });
  if (!response?.ok) return showMessage(response?.error || "Could not block this domain.", true);
  showMessage(response.message);
  await refresh();
});

byId("blockForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = byId("domainInput");
  const response = await send("NEOX_BLOCK_DOMAIN", { domain: input.value });
  if (!response?.ok) return showMessage(response?.error || "Could not add the domain.", true);
  input.value = "";
  showMessage(response.message);
  await refresh();
});

byId("clearEventsButton").addEventListener("click", async () => {
  const response = await send("NEOX_CLEAR_EVENTS");
  if (!response?.ok) return showMessage(response?.error || "Could not clear events.", true);
  await refresh();
});

void refresh().catch((error) => {
  byId("siteName").textContent = "NeoX could not initialize";
  byId("siteUrl").textContent = error.message;
});
