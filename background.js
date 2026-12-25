import { analyzeUrl } from "./security/url-analyzer.js";
import { classifyDownloadDanger } from "./security/download-classifier.js";

const MAX_EVENTS = 50;
const DYNAMIC_RULE_ID_MIN = 50000;
const DYNAMIC_RULE_ID_RANGE = 500000;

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
  if (!current.neoXSettings || typeof current.neoXSettings !== "object") {
    defaults.neoXSettings = { localUrlAnalysis: true, downloadAlerts: true };
  }
  if (Object.keys(defaults).length) await chrome.storage.local.set(defaults);
}

function normalizeDomain(input) {
  if (typeof input !== "string" || input.trim().length === 0 || input.length > 260) {
    throw new Error("Enter a valid domain name.");
  }

  let candidate = input.trim().toLowerCase();
  if (candidate.includes("://")) {
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      throw new Error("The website address is not valid.");
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== "/") {
      throw new Error("Enter only a domain, without a path, query, or credentials.");
    }
    candidate = parsed.hostname;
  }

  candidate = candidate.replace(/\.$/, "");
  if (candidate.startsWith("www.")) candidate = candidate.slice(4);

  if (
    candidate.length > 253 ||
    candidate.length < 4 ||
    !candidate.includes(".") ||
    candidate.startsWith("[") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(candidate)
  ) {
    throw new Error("Enter a public domain name, not an IP address or local hostname.");
  }

  const labels = candidate.split(".");
  const valid = labels.every((label) =>
    label.length >= 1 &&
    label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
  if (!valid) throw new Error("The domain contains invalid characters.");
  return candidate;
}

function hashDomain(domain) {
  let hash = 2166136261;
  for (let index = 0; index < domain.length; index += 1) {
    hash ^= domain.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return DYNAMIC_RULE_ID_MIN + ((hash >>> 0) % DYNAMIC_RULE_ID_RANGE);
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

async function addBlockedDomain(input) {
  const domain = normalizeDomain(input);
  const stored = await chrome.storage.local.get(["blockedDomains"]);
  const blockedDomains = Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];

  if (blockedDomains.some((entry) => entry.domain === domain)) {
    return { ok: true, message: domain + " is already blocked.", blockedDomains };
  }

  const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
  const usedIds = new Set(existingRules.map((rule) => rule.id));
  let ruleId = hashDomain(domain);
  let attempts = 0;

  while (usedIds.has(ruleId) && attempts < DYNAMIC_RULE_ID_RANGE) {
    ruleId = DYNAMIC_RULE_ID_MIN + ((ruleId - DYNAMIC_RULE_ID_MIN + 1) % DYNAMIC_RULE_ID_RANGE);
    attempts += 1;
  }
  if (attempts >= DYNAMIC_RULE_ID_RANGE) throw new Error("No available NeoX blocking rule IDs remain.");

  const rule = {
    id: ruleId,
    priority: 1,
    action: { type: "block" },
    condition: { urlFilter: "||" + domain + "^" }
  };

  await chrome.declarativeNetRequest.updateDynamicRules({ addRules: [rule] });

  const updated = [
    ...blockedDomains,
    { domain, ruleId, addedAt: new Date().toISOString() }
  ];
  await chrome.storage.local.set({ blockedDomains: updated });
  await appendEvent({
    category: "domain-blocked",
    severity: "info",
    domain,
    message: "User added " + domain + " to the local blocklist."
  });
  return { ok: true, message: domain + " is now blocked by NeoX.", blockedDomains: updated };
}

async function removeBlockedDomain(input) {
  const domain = normalizeDomain(input);
  const stored = await chrome.storage.local.get(["blockedDomains"]);
  const blockedDomains = Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];
  const entry = blockedDomains.find((item) => item.domain === domain);

  if (!entry) {
    return { ok: true, message: domain + " was not in the NeoX blocklist.", blockedDomains };
  }

  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [entry.ruleId] });
  const updated = blockedDomains.filter((item) => item.domain !== domain);
  await chrome.storage.local.set({ blockedDomains: updated });
  await appendEvent({
    category: "domain-unblocked",
    severity: "info",
    domain,
    message: "User removed " + domain + " from the local blocklist."
  });
  return { ok: true, message: domain + " was removed from the NeoX blocklist.", blockedDomains: updated };
}

async function handleDangerousDownload(downloadId, danger, createdItem = null) {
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
  void ensureDefaults();
});

chrome.runtime.onStartup.addListener(() => {
  void ensureDefaults();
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
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith("chrome-extension://" + chrome.runtime.id + "/")) {
    sendResponse({ ok: false, error: "This operation is only available to NeoX extension pages." });
    return false;
  }

  (async () => {
    switch (message?.type) {
      case "NEOX_GET_STATE": {
        await ensureDefaults();
        const stored = await chrome.storage.local.get([
          "blockedDomains",
          "securityEvents",
          "unreadDownloadAlerts",
          "neoXSettings"
        ]);
        return {
          ok: true,
          blockedDomains: stored.blockedDomains,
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
      case "NEOX_ANALYZE_URL":
        return { ok: true, analysis: analyzeUrl(message.url) };
      case "NEOX_BLOCK_DOMAIN":
        return await addBlockedDomain(message.domain);
      case "NEOX_UNBLOCK_DOMAIN":
        return await removeBlockedDomain(message.domain);
      case "NEOX_MARK_DOWNLOAD_ALERTS_READ":
        await chrome.storage.local.set({ unreadDownloadAlerts: 0 });
        await updateDangerBadge(0);
        return { ok: true };
      case "NEOX_CLEAR_EVENTS":
        await chrome.storage.local.set({ securityEvents: [] });
        return { ok: true };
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
