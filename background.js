import { analyzeUrl } from "./security/url-analyzer.js";
import { classifyDownloadDanger } from "./security/download-classifier.js";
import { createBlocklistManager } from "./security/blocklist-manager.js";
import { isTrustedExtensionSender } from "./security/message-policy.js";
import { createNavigationMonitor } from "./security/navigation-monitor.js";

const NATIVE_HOST_NAME = "com.neox.fileguard";

const MAX_EVENTS = 50;
let localUrlAnalysisEnabled = true;
let fileGuardScanBusy = false;

async function ensureDefaults() {
  const current = await chrome.storage.local.get([
    "blockedDomains",
    "securityEvents",
    "unreadDownloadAlerts",
    "neoXSettings"
  ]);

  const defaults = {};
  if (!Array.isArray(current.blockedDomains)) defaults.blockedDomains = [];
  if (!Array.isArray(current.securityEvents)) defaults.securityEvents = [];
  if (!Number.isInteger(current.unreadDownloadAlerts)) defaults.unreadDownloadAlerts = 0;
  const existingSettings = current.neoXSettings && typeof current.neoXSettings === "object"
    ? current.neoXSettings
    : {};
  defaults.neoXSettings = {
    localUrlAnalysis: existingSettings.localUrlAnalysis !== false,
    downloadAlerts: existingSettings.downloadAlerts !== false,
    pageScanEnabled: existingSettings.pageScanEnabled !== false,
    navigationProtection: existingSettings.navigationProtection !== false
  };
  localUrlAnalysisEnabled = defaults.neoXSettings.localUrlAnalysis;
  if (JSON.stringify(defaults.neoXSettings) !== JSON.stringify(existingSettings) ||
      Object.keys(defaults).some((key) => key !== "neoXSettings")) {
    await chrome.storage.local.set(defaults);
  }
}

async function appendEvent(event) {
  const stored = await chrome.storage.local.get(["securityEvents"]);
  const events = Array.isArray(stored.securityEvents) ? stored.securityEvents : [];
  events.unshift({
    id: Date.now() + "-" + Math.random().toString(16).slice(2, 8),
    timestamp: new Date().toISOString(),
    ...event
  });
  await chrome.storage.local.set({ securityEvents: events.slice(0, MAX_EVENTS) });
}

async function updateDangerBadge(count) {
  await chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  await chrome.action.setBadgeText({ text: count > 0 ? "!" : "" });
}

function safeDownloadName(fullPath) {
  if (typeof fullPath !== "string") return "Unknown download";
  const parts = fullPath.split(/[\\/]/);
  return (parts[parts.length - 1] || "Unknown download")
    .replace(/[\\u0000-\\u001f]/g, "")
    .slice(0, 260);
}

async function getRecentScannableDownloads() {
  try {
    const items = await chrome.downloads.search({ limit: 30, orderBy: ["-startTime"] });
    return items
      .filter(item => item && Number.isInteger(item.id) && item.id > 0 &&
        item.state === "complete" && item.exists !== false &&
        typeof item.filename === "string" && item.filename.length > 0 && item.filename.length <= 4096)
      .slice(0, 5)
      .map(item => ({
        id: item.id,
        fileName: safeDownloadName(item.filename),
        fileSize: Number.isFinite(item.fileSize) && item.fileSize >= 0 ? item.fileSize : null,
        danger: typeof item.danger === "string" ? item.danger : "unknown",
        state: "complete"
      }));
  } catch {
    return [];
  }
}

function requestNativeHost(payload, timeoutMs = 30000) {
  return new Promise(resolve => {
    let port;
    let settled = false;
    const finish = response => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      try { port?.disconnect(); } catch { /* Port may already be closed. */ }
      resolve(response);
    };
    const timeout = setTimeout(() => finish({
      ok: false, status: "timed_out",
      message: "The NeoX Windows companion did not respond in time.",
      requestId: payload.requestId
    }), timeoutMs);

    try {
      port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
      port.onMessage.addListener(message => {
        if (!message || message.requestId !== payload.requestId) return;
        if (message.type === "progress") return;
        if (message.type === "response") finish(message);
      });
      port.onDisconnect.addListener(() => {
        const error = chrome.runtime.lastError;
        finish({
          ok: false,
          status: "native_host_unavailable",
          message: error?.message
            ? "The NeoX Windows companion could not be reached. Check its installation and restart Chrome."
            : "The NeoX Windows companion disconnected before completing the request.",
          requestId: payload.requestId
        });
      });
      port.postMessage(payload);
    } catch {
      finish({
        ok: false,
        status: "native_host_unavailable",
        message: "The NeoX Windows companion is not installed or registered. Install FileGuard and restart Chrome.",
        requestId: payload.requestId
      });
    }
  });
}

async function getFileGuardStatus() {
  if (fileGuardScanBusy) {
    return { ok: false, status: "busy", message: "A Microsoft Defender scan is already running." };
  }
  return requestNativeHost({
    type: "get_status", protocolVersion: 1, requestId: crypto.randomUUID()
  });
}

async function scanChromeDownload(downloadId) {
  if (!Number.isInteger(downloadId) || downloadId <= 0 || downloadId > 2147483647) {
    return { ok: false, status: "invalid_request", message: "The Chrome download identifier is invalid." };
  }
  if (fileGuardScanBusy) {
    return { ok: false, status: "busy", message: "Another FileGuard scan is already running." };
  }

  fileGuardScanBusy = true;
  try {
    const matches = await chrome.downloads.search({ id: downloadId });
    const item = matches.find(candidate => candidate && candidate.id === downloadId);
    if (!item || item.state !== "complete" || item.exists === false ||
        typeof item.filename !== "string" || item.filename.length === 0 || item.filename.length > 4096) {
      return { ok: false, status: "download_unavailable",
        message: "NeoX can scan only a completed Chrome download whose local file still exists." };
    }

    const fileName = safeDownloadName(item.filename);
    const fileSize = Number.isFinite(item.fileSize) && item.fileSize >= 0 ? item.fileSize : null;
    const response = await requestNativeHost({
      type: "scan_download", protocolVersion: 1, requestId: crypto.randomUUID(),
      downloadId, filePath: item.filename
    }, 31 * 60 * 1000);

    const status = typeof response.status === "string" ? response.status : "failed";
    const message = typeof response.message === "string"
      ? response.message.slice(0, 500)
      : "The Microsoft Defender scan did not return a verified result.";
    await appendEvent({
      category: "fileguard-scan",
      severity: status === "scan_request_returned_unverified" ? "info" : "warning",
      title: status === "scan_request_returned_unverified" ? "Defender scan request returned; verdict unknown" :
        status === "access_denied" ? "Windows denied the Defender scan request" :
        status === "elevation_required" ? "FileGuard needs an elevated scan" :
        status === "review_required" ? "Microsoft Defender requires review" : "FileGuard scan did not complete",
      message,
      source: "microsoft-defender-native-host",
      downloadId, fileName, fileSize, status, verdict: "unknown",
      defenderExitCode: Number.isInteger(response.defenderExitCode) ? response.defenderExitCode : null,
      defenderProviderReturnCode: Number.isInteger(response.defenderProviderReturnCode) ? response.defenderProviderReturnCode : null,
      defenderScanAttempted: status !== "native_host_unavailable" && status !== "invalid_request" && status !== "download_unavailable",
      defenderScanRequestAccepted: status === "scan_request_returned_unverified",
      independentNeoXScan: false
    });
    return {
      ok: response.ok === true, status, message, verdict: "unknown",
      defenderExitCode: Number.isInteger(response.defenderExitCode) ? response.defenderExitCode : null,
      defenderProviderReturnCode: Number.isInteger(response.defenderProviderReturnCode) ? response.defenderProviderReturnCode : null,
      fileName, fileSize, downloadId
    };
  } catch {
    return { ok: false, status: "failed",
      message: "NeoX could not complete the selected download scan request.", verdict: "unknown" };
  } finally {
    fileGuardScanBusy = false;
  }
}

const blocklistManager = createBlocklistManager({
  storage: {
    get: (keys) => chrome.storage.local.get(keys),
    set: (values) => chrome.storage.local.set(values)
  },
  dnr: {
    getDynamicRules: () => chrome.declarativeNetRequest.getDynamicRules(),
    updateDynamicRules: (update) => chrome.declarativeNetRequest.updateDynamicRules(update)
  }
});

const navigationMonitor = createNavigationMonitor({
  analyze: analyzeUrl,
  onAlert: appendEvent
});

// Analyze only committed main-frame destinations. ensureDefaults refreshes the
// cached user preference before any passive navigation analysis is performed.
chrome.webNavigation?.onCommitted?.addListener((details) => {
  void ensureDefaults()
    .then(() => localUrlAnalysisEnabled ? navigationMonitor.onCommitted(details) : false)
    .catch((error) => {
      console.warn("NeoX navigation analysis could not be recorded:", error);
    });
});

async function addBlockedDomain(input) {
  const result = await blocklistManager.add(input);
  if (result.changed) {
    try {
      await appendEvent({
        category: "domain-blocked",
        severity: "info",
        domain: result.blockedDomains[result.blockedDomains.length - 1]?.domain,
        message: result.message
      });
    } catch (error) {
      console.warn("NeoX blocked the domain but could not append the event:", error);
    }
  }
  return { ok: true, message: result.message, blockedDomains: result.blockedDomains };
}

async function removeBlockedDomain(input) {
  const result = await blocklistManager.remove(input);
  if (result.changed) {
    try {
      await appendEvent({
        category: "domain-unblocked",
        severity: "info",
        message: result.message
      });
    } catch (error) {
      console.warn("NeoX unblocked the domain but could not append the event:", error);
    }
  }
  return { ok: true, message: result.message, blockedDomains: result.blockedDomains };
}

async function handleDangerousDownload(downloadId, danger, createdItem = null) {
  const preference = await chrome.storage.local.get(["neoXSettings"]);
  if (preference.neoXSettings?.downloadAlerts === false) return;

  let origin = "Unknown source";
  let extension = "unknown";
  try {
    let item = createdItem;
    if (!item) {
      const matches = await chrome.downloads.search({ id: downloadId });
      item = matches[0];
    }
    if (item) {
      const source = item.finalUrl || item.url;
      if (source) origin = new URL(source).origin;
      const filename = (item.filename || "").split(/[\\/]/).pop() || "";
      const parts = filename.split(".");
      if (parts.length > 1) extension = parts.pop().slice(0, 12).toLowerCase();
    }
  } catch {
    // Metadata failures must never be interpreted as a clean scan.
  }

  const stored = await chrome.storage.local.get(["securityEvents", "unreadDownloadAlerts"]);
  const events = Array.isArray(stored.securityEvents) ? stored.securityEvents : [];
  const existingIndex = events.findIndex((event) =>
    event.category === "browser-download-warning" && event.downloadId === downloadId
  );
  const existingEvent = existingIndex >= 0 ? events[existingIndex] : null;

  const resolvedStates = new Set(["safe", "deepScannedSafe"]);
  if (resolvedStates.has(danger)) {
    if (!existingEvent) return;
    events[existingIndex] = {
      ...existingEvent,
      currentDangerState: danger,
      classification: "cleared",
      severity: "info",
      title: "Chrome reports the download as safe after review",
      message: "Chrome's latest download state is " + danger + ". This is Chrome's result, not an independent NeoX file scan.",
      updatedAt: new Date().toISOString()
    };
    await chrome.storage.local.set({ securityEvents: events.slice(0, MAX_EVENTS) });
    return;
  }

  const classification = classifyDownloadDanger(danger);
  if (!classification) return;

  const event = {
    id: existingEvent?.id || (Date.now() + "-" + Math.random().toString(16).slice(2, 8)),
    timestamp: existingEvent?.timestamp || new Date().toISOString(),
    updatedAt: existingEvent ? new Date().toISOString() : null,
    category: "browser-download-warning",
    severity: classification.severity,
    classification: classification.level,
    title: classification.title,
    message: classification.message,
    downloadId,
    danger,
    currentDangerState: danger,
    origin,
    fileExtension: extension,
    source: "chrome-downloads-danger-state",
    neoXFileScanPerformed: false
  };

  if (existingIndex >= 0) {
    events[existingIndex] = event;
  } else {
    events.unshift(event);
  }

  const unread = Number.isInteger(stored.unreadDownloadAlerts) ? stored.unreadDownloadAlerts : 0;
  const nextUnread = existingEvent ? unread : Math.min(unread + 1, 99);
  await chrome.storage.local.set({
    securityEvents: events.slice(0, MAX_EVENTS),
    unreadDownloadAlerts: nextUnread
  });
  await updateDangerBadge(nextUnread);
}

let downloadProcessingQueue = Promise.resolve();

function enqueueDownloadEvent(downloadId, danger, item = null) {
  downloadProcessingQueue = downloadProcessingQueue
    .then(() => handleDangerousDownload(downloadId, danger, item))
    .catch((error) => {
      console.error("NeoX could not process a download danger state:", error);
    });
}

chrome.runtime.onInstalled.addListener(() => {
  void ensureDefaults()
    .then(() => blocklistManager.reconcile())
    .catch((error) => console.error("NeoX installation reconciliation failed:", error));
});

chrome.runtime.onStartup.addListener(() => {
  void ensureDefaults()
    .then(() => blocklistManager.reconcile())
    .catch((error) => console.error("NeoX startup reconciliation failed:", error));
});

chrome.downloads.onCreated.addListener((item) => {
  if (item && typeof item.danger === "string") {
    enqueueDownloadEvent(item.id, item.danger, item);
  }
});

chrome.downloads.onChanged.addListener((delta) => {
  if (delta.danger && typeof delta.danger.current === "string") {
    enqueueDownloadEvent(delta.id, delta.danger.current);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isTrustedExtensionSender(sender, chrome.runtime.id)) {
    sendResponse({ ok: false, error: "This operation is only available to NeoX extension pages." });
    return false;
  }

  (async () => {
    switch (message?.type) {
      case "NEOX_GET_STATE": {
        await ensureDefaults();
        const reconciledDomains = await blocklistManager.reconcile();
        const stored = await chrome.storage.local.get([
          "blockedDomains",
          "securityEvents",
          "unreadDownloadAlerts",
          "neoXSettings"
        ]);
        return {
          ok: true,
          blockedDomains: reconciledDomains,
          securityEvents: stored.securityEvents,
          unreadDownloadAlerts: stored.unreadDownloadAlerts,
          recentScannableDownloads: await getRecentScannableDownloads(),
          settings: stored.neoXSettings,
          capabilities: {
            localUrlAnalysis: true,
            userManagedDomainBlocking: true,
            chromeDownloadDangerSignals: true,
            mainFrameNavigationMonitoring: true,
            nativeMessagingBridge: true,
            fileGuardUsesMicrosoftDefender: true,
            liveThreatReputation: false,
            fileContentScanning: false,
            windowsCompanion: false
          }
        };
      }
      case "NEOX_ANALYZE_URL": {
        await ensureDefaults();
        const preference = await chrome.storage.local.get(["neoXSettings"]);
        if (preference.neoXSettings?.localUrlAnalysis === false) {
          return {
            ok: true,
            analysis: {
              status: "disabled",
              summary: "Local URL analysis is disabled in NeoX settings.",
              assessmentType: "disabled-by-user",
              reputationChecked: false,
              signals: []
            }
          };
        }
        return { ok: true, analysis: analyzeUrl(message.url) };
      }
      case "NEOX_GET_FILEGUARD_STATUS":
        return await getFileGuardStatus();
      case "NEOX_SCAN_DOWNLOAD":
        return await scanChromeDownload(message.downloadId);
      case "NEOX_BLOCK_DOMAIN":
        return await addBlockedDomain(message.domain);
      case "NEOX_UNBLOCK_DOMAIN":
        return await removeBlockedDomain(message.domain);
      case "NEOX_MARK_DOWNLOAD_ALERTS_READ":
        await chrome.storage.local.set({ unreadDownloadAlerts: 0 });
        await updateDangerBadge(0);
        return { ok: true };
      case "NEOX_CLEAR_EVENTS":
        await chrome.storage.local.set({ securityEvents: [], unreadDownloadAlerts: 0 });
        await updateDangerBadge(0);
        return { ok: true };
      case "NEOX_UPDATE_SETTINGS": {
        const updates = message.settings;
        const allowedKeys = new Set(["localUrlAnalysis", "downloadAlerts", "pageScanEnabled", "navigationProtection"]);
        if (!updates || typeof updates !== "object" || Array.isArray(updates)) {
          return { ok: false, error: "Invalid settings payload." };
        }
        const keys = Object.keys(updates);
        if (keys.length === 0 || keys.some((key) => !allowedKeys.has(key) || typeof updates[key] !== "boolean")) {
          return { ok: false, error: "Only supported boolean NeoX settings can be updated." };
        }
        await ensureDefaults();
        const stored = await chrome.storage.local.get(["neoXSettings"]);
        const settings = { ...stored.neoXSettings, ...updates };
        await chrome.storage.local.set({ neoXSettings: settings });
        if (Object.hasOwn(updates, "localUrlAnalysis")) {
          localUrlAnalysisEnabled = updates.localUrlAnalysis;
        }
        return { ok: true, settings };
      }
      default:
        return { ok: false, error: "Unknown NeoX message type." };
    }
  })().then(sendResponse).catch((error) => {
    sendResponse({
      ok: false,
      error: error instanceof Error ? error.message : "NeoX encountered an unexpected error."
    });
  });

  return true;
});
