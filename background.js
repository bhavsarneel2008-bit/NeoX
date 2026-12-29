import { analyzeUrl } from "./security/url-analyzer.js";
import { classifyDownloadDanger } from "./security/download-classifier.js";
import { createBlocklistManager } from "./security/blocklist-manager.js";
import { isTrustedExtensionSender } from "./security/message-policy.js";
import { createNavigationMonitor } from "./security/navigation-monitor.js";

const MAX_EVENTS = 50;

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

const navigationMonitor = createNavigationMonitor({
  analyze: analyzeUrl,
  onAlert: (event) => appendEvent(event)
});

let navigationQueue = Promise.resolve();

function enqueueNavigation(operation) {
  navigationQueue = navigationQueue
    .then(operation)
    .catch((error) => console.error("NeoX navigation monitoring failed:", error));
  return navigationQueue;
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

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  void enqueueNavigation(async () => {
    const stored = await chrome.storage.local.get(["neoXSettings"]);
    if (stored.neoXSettings?.navigationProtection === false) {
      navigationMonitor.onErrorOccurred(details);
      return;
    }
    navigationMonitor.onBeforeNavigate(details);
  });
});

chrome.webNavigation.onBeforeRedirect.addListener((details) => {
  void enqueueNavigation(async () => {
    const stored = await chrome.storage.local.get(["neoXSettings"]);
    if (stored.neoXSettings?.navigationProtection === false) {
      navigationMonitor.onErrorOccurred(details);
      return;
    }
    if (typeof details.redirectUrl !== "string") return;
    navigationMonitor.onBeforeNavigate({
      ...details,
      url: details.redirectUrl
    });
  });
});

chrome.webNavigation.onCommitted.addListener((details) => {
  void enqueueNavigation(async () => {
    const stored = await chrome.storage.local.get(["neoXSettings"]);
    if (stored.neoXSettings?.navigationProtection === false) {
      navigationMonitor.onErrorOccurred(details);
      return;
    }
    await navigationMonitor.onCommitted(details);
  });
});

chrome.webNavigation.onErrorOccurred.addListener((details) => {
  void enqueueNavigation(async () => navigationMonitor.onErrorOccurred(details));
});

chrome.tabs.onRemoved.addListener((tabId) => {
  navigationMonitor.onTabRemoved(tabId);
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
          settings: stored.neoXSettings,
          capabilities: {
            localUrlAnalysis: true,
            userManagedDomainBlocking: true,
            chromeDownloadDangerSignals: true,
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
        if (settings.navigationProtection === false) navigationMonitor.clearAll();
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
